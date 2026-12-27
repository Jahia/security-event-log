import {createUser, deleteUser, grantRoles} from '@jahia/cypress';
import {currentLine, eventsLike, expectAbsentFromLog, findEvent, parseEvents, randomSecret, readLog} from '../utils/securityEvents';
import {
    editableValues,
    nodeTypeAt,
    permissionPaths,
    PERMISSION,
    PID,
    readConfigurationFile,
    readSettings,
    ROLE,
    restoreSettings,
    saveSettings,
    SettingsChange
} from '../utils/settings';

describe('The GraphQL API of the settings', () => {
    // The user root passes every access check of Jahia, so two other users prove the permission.
    const admin = {username: 'siem-cy-settings-admin', password: randomSecret()};
    const editor = {username: 'siem-cy-settings-none', password: randomSecret()};
    const marker = '# default configuration - won\'t be overridden';
    const settleMs = 2000;
    let original: SettingsChange;
    let start: number;

    before(() => {
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.errors, 'errors of the first read').to.deep.equal([]);
            original = editableValues(answer.value);
        });
        createUser(admin.username, admin.password);
        createUser(editor.username, editor.password);
        grantRoles('/', [ROLE], admin.username, 'USER');
    });

    after(() => {
        cy.apolloClient();
        restoreSettings(original);
        deleteUser(admin.username);
        deleteUser(editor.username);
    });

    beforeEach(() => {
        cy.apolloClient();
        restoreSettings(original);
        currentLine().then(line => {
            start = line;
        });
    });

    it('installs the permission and the role of the module', () => {
        permissionPaths().then(paths => {
            expect(paths).to.have.length(1);
            expect(paths[0]).to.match(new RegExp(`^/modules/security-event-log/[^/]+/permissions/${PERMISSION}$`));
        });
        nodeTypeAt(`/roles/${ROLE}`).should('equal', 'jnt:role');
    });

    it('gives the settings, the file and the limits of the numbers to a user who has the role', () => {
        cy.apolloClient(admin);

        readSettings().then(answer => {
            expect(answer.errors).to.deep.equal([]);
            const settings = answer.value;
            expect(settings.enabled).to.equal(true);
            expect(settings.fileName).to.equal('security-events.log');
            expect(settings.filePermissions).to.equal('rw-------');
            expect(settings.logFile).to.match(/\/security-events\.log$/);
            expect(settings.invalidKeys).to.deep.equal([]);
            expect(settings.limits.map(limit => limit.key)).to.deep.equal([
                'maxFileSizeMb',
                'retentionDays',
                'maxTotalSizeMb',
                'queueSize'
            ]);
            expect(settings.watchedRequests.length, 'default rules').to.be.greaterThan(0);
        });
    });

    it('saves a change of a user who has the role, records it with the old and the new value, and writes the file', () => {
        const days = (original.retentionDays || 0) + 7;
        cy.apolloClient(admin);

        saveSettings({retentionDays: days, trustedProxies: ['10.0.0.0/8', '192.168.1.10']}).then(answer => {
            expect(answer.errors).to.deep.equal([]);
            expect(answer.value.saved).to.equal(true);
            expect(answer.value.changedKeys).to.deep.equal(['retentionDays', 'trustedProxies']);
            expect(answer.value.errors).to.deep.equal([]);
        });

        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            category: 'audit-log',
            source: 'security-event-log',
            outcome: 'success',
            actor: admin.username,
            target: PID,
            'detail.old.retentionDays': String(original.retentionDays),
            'detail.new.retentionDays': String(days)
        }).then(event => {
            expect(event.detail.changedKeys).to.deep.equal(['retentionDays', 'trustedProxies']);
            expect(event.detail['new.trustedProxies']).to.deep.equal(['10.0.0.0/8', '192.168.1.10']);
            expect(event.sourceIp, 'sourceIp').to.be.a('string').and.not.equal('');
        });
        findEvent(start, {eventType: 'OSGI_CONFIG_UPDATED', actor: admin.username, target: PID});
        findEvent(start, {eventType: 'AUDIT_LOG_SETTINGS_CHANGED', source: 'security-event-log'});

        readSettings().then(answer => {
            expect(answer.value.retentionDays).to.equal(days);
            expect(answer.value.trustedProxies).to.deep.equal(['10.0.0.0/8', '192.168.1.10']);
        });

        // Jahia writes the file of the configuration a moment after the change. Nothing shows the end
        // of the write to a client.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        readConfigurationFile().then(lines => {
            expect(lines[0], 'first line of the file').to.equal(marker);
            expect(
                lines.filter(line => /^retentionDays\s*=/.test(line)),
                'retentionDays in the file'
            ).to.deep.equal([`retentionDays = ${days}`]);
            expect(
                lines.some(line => /^trustedProxies\s*=\s*10\.0\.0\.0\/8, 192\.168\.1\.10$/.test(line)),
                'trustedProxies in the file'
            ).to.equal(true);
            expect(
                lines.some(line => /^fileName\s*=/.test(line)),
                'a key that the save did not change'
            ).to.equal(true);
        });
    });

    it('records a rule without the value of its condition, and a list that a save empties', () => {
        const value = randomSecret();
        cy.apolloClient(admin);

        saveSettings({watchedRequests: ['TOOL_CALL:GET:/modules/caf%C3%A9?mode=first']}).then(answer => {
            expect(answer.value.saved).to.equal(true);
        });
        saveSettings({watchedRequests: [`TOOL_CALL:GET:/modules/caf%C3%A9?mode=${value}`]}).then(answer => {
            expect(answer.value.saved).to.equal(true);
        });
        // The module applies the rule in another thread. Nothing shows the end of it to a client.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        cy.request({url: `/modules/caf%C3%A9?mode=${value}`, failOnStatusCode: false, log: false});
        findEvent(start, {eventType: 'TOOL_CALL', source: 'request'});
        saveSettings({watchedRequests: []}).then(answer => {
            expect(answer.value.saved).to.equal(true);
        });

        // The third save must be in the file before the read.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        readLog(start).then(snapshot => {
            const saves = eventsLike(parseEvents(snapshot), {eventType: 'AUDIT_LOG_SETTINGS_SAVED'});
            const rule = 'TOOL_CALL:GET:/modules/caf%C3%A9?mode';
            expect(saves, 'saves').to.have.length(3);
            expect(saves[1].detail['old.watchedRequests']).to.deep.equal([rule]);
            expect(saves[1].detail['new.watchedRequests']).to.deep.equal([rule]);
            expect(saves[1].detail.changedConditions).to.deep.equal([rule]);
            expect(saves[2].detail['new.watchedRequests']).to.deep.equal([]);
        });
        expectAbsentFromLog({'the value of the condition': value});
    });

    it('changes nothing and records nothing when the values are the stored ones', () => {
        cy.apolloClient(admin);

        saveSettings({retentionDays: original.retentionDays}).then(answer => {
            expect(answer.value.saved).to.equal(true);
            expect(answer.value.changedKeys).to.deep.equal([]);
        });

        // An event that must not come has nothing to wait for.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        readLog(start).then(snapshot => {
            expect(eventsLike(parseEvents(snapshot), {eventType: 'AUDIT_LOG_SETTINGS_SAVED'})).to.have.length(0);
        });
    });

    it('refuses values that are not valid, names them, and saves no part of the change', () => {
        cy.apolloClient(admin);
        // Jahia replaces such a text in a configuration file by a system property: a rule cannot hold it.
        const placeholder = ['TOOL_CALL:GET:/x$', 'user.home}'].join('{');

        saveSettings({
            retentionDays: -1,
            queueSize: 500,
            clientIpHeader: 'X Forwarded For',
            trustedProxies: ['10.0.0.0/8', 'proxy.local', '0.0.0.0/0'],
            watchedRequests: ['lower:GET:/x', placeholder, 'LOGIN_SUCCESS:GET:/x', 'TOOL_CALL:GET:/x%2']
        }).then(answer => {
            expect(answer.errors).to.deep.equal([]);
            expect(answer.value.saved).to.equal(false);
            expect(answer.value.changedKeys).to.deep.equal([]);
            expect(answer.value.errors).to.deep.include({key: 'retentionDays', item: null});
            expect(answer.value.errors).to.deep.include({key: 'clientIpHeader', item: null});
            expect(answer.value.errors).to.deep.include({key: 'trustedProxies', item: 'proxy.local'});
            expect(answer.value.errors).to.deep.include({key: 'trustedProxies', item: '0.0.0.0/0'});
            expect(answer.value.errors).to.deep.include({key: 'watchedRequests', item: 'lower:GET:/x'});
            expect(answer.value.errors).to.deep.include({key: 'watchedRequests', item: placeholder});
            // The module writes this type itself, and the escape of the other rule has one digit.
            expect(answer.value.errors).to.deep.include({key: 'watchedRequests', item: 'LOGIN_SUCCESS:GET:/x'});
            expect(answer.value.errors).to.deep.include({key: 'watchedRequests', item: 'TOOL_CALL:GET:/x%2'});
        });

        readSettings().then(answer => {
            expect(answer.value.queueSize, 'the valid value of a refused change').to.equal(original.queueSize);
            expect(answer.value.retentionDays).to.equal(original.retentionDays);
        });
    });

    it('refuses a read and a save of a user who does not have the role', () => {
        cy.apolloClient(editor);

        readSettings().then(answer => {
            expect(answer.value, 'settings').to.equal(null);
            expect(answer.errors, 'errors').to.have.length.greaterThan(0);
        });
        saveSettings({retentionDays: (original.retentionDays || 0) + 3}).then(answer => {
            expect(answer.value, 'answer of the save').to.equal(null);
            expect(answer.errors, 'errors').to.have.length.greaterThan(0);
        });

        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.retentionDays).to.equal(original.retentionDays);
        });
        readLog(start).then(snapshot => {
            expect(eventsLike(parseEvents(snapshot), {eventType: 'AUDIT_LOG_SETTINGS_SAVED'})).to.have.length(0);
        });
    });

    it('refuses a visitor who did not sign in', () => {
        cy.request({
            method: 'POST',
            url: '/modules/graphql',
            body: {query: '{securityEventLog {settings {enabled logFile}}}'},
            failOnStatusCode: false
        }).then(response => {
            expect(response.body?.data?.securityEventLog?.settings ?? null, 'settings').to.equal(null);
            expect(JSON.stringify(response.body)).to.not.contain('security-events.log');
        });
    });

    it('records who turned the log off, and who turned it on again', () => {
        cy.apolloClient(admin);

        saveSettings({enabled: false}).then(answer => {
            expect(answer.value.changedKeys).to.deep.equal(['enabled']);
        });
        // The module applies the change in another thread. Nothing shows the end of it to a client,
        // and the next save must find the log off.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        saveSettings({enabled: true}).then(answer => {
            expect(answer.value.changedKeys).to.deep.equal(['enabled']);
        });

        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            'detail.old.enabled': 'true',
            'detail.new.enabled': 'false'
        });
        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            'detail.old.enabled': 'false',
            'detail.new.enabled': 'true'
        });
    });
});
