import {createUser, deleteUser, grantRoles} from '@jahia/cypress';
import {currentLine, eventsLike, findEvent, parseEvents, randomSecret, readLog} from '../utils/securityEvents';
import {editableValues, PID, readSettings, ROLE, saveSettings, SCREEN_URL, SettingsChange} from '../utils/settings';

describe('The administration screen of the settings', () => {
    // The user root passes every access check of Jahia, so two other users prove the permission.
    const admin = {username: 'siem-cy-screen-admin', password: randomSecret()};
    const editor = {username: 'siem-cy-screen-none', password: randomSecret()};
    const settleMs = 2000;
    const loadTimeout = {timeout: 30000};
    let original: SettingsChange;
    let start: number;

    const field = (name: string) => cy.get(`#sel-${name}`, loadTimeout);
    const part = (name: string) => cy.get(`[data-sel-role="${name}"]`);

    const openScreenAs = (user: {username: string; password: string}) => {
        cy.login(user.username, user.password);
        cy.visit(SCREEN_URL);
    };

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
        saveSettings(original);
        deleteUser(admin.username);
        deleteUser(editor.username);
    });

    beforeEach(() => {
        cy.apolloClient();
        saveSettings(original);
        currentLine().then(line => {
            start = line;
        });
    });

    it('shows the stored settings to a user who has the role', () => {
        openScreenAs(admin);

        cy.contains('h2', 'Security event log', loadTimeout).should('be.visible');
        cy.title().should('contain', 'Security event log');
        field('enabled').should('be.checked');
        field('retentionDays').should('have.value', String(original.retentionDays));
        field('queueSize').should('have.value', String(original.queueSize));
        field('watchedRequests').invoke('val').should('equal', original.watchedRequests.join('\n'));
        part('log-file').invoke('text').should('match', /\/security-events\.log$/);
        part('file-permissions').should('have.text', 'rw-------');
        // The folder, the name and the permissions of the file have no field.
        cy.get('#sel-directory, #sel-fileName, #sel-filePermissions').should('not.exist');
        // Each field has a label, and its hint is its description.
        cy.get('label[for="sel-retentionDays"]').should('have.text', 'Days that an old file is kept');
        field('retentionDays').should('have.attr', 'aria-describedby', 'sel-retentionDays-hint');
        cy.get('#sel-retentionDays-hint').should('contain.text', 'From 0 to 36500.');
    });

    it('saves a change, says so, and the log records it with the user', () => {
        const days = (original.retentionDays || 0) + 11;
        openScreenAs(admin);

        field('retentionDays').clear();
        field('retentionDays').type(String(days));
        part('save').click();

        part('status').should('contain.text', 'The settings are saved.');
        field('retentionDays').should('have.value', String(days));
        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            target: PID,
            'detail.old.retentionDays': String(original.retentionDays),
            'detail.new.retentionDays': String(days)
        }).then(event => {
            expect(event.detail.changedKeys).to.deep.equal(['retentionDays']);
        });
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.retentionDays).to.equal(days);
        });
    });

    it('names a value that is not valid, moves to its field, and saves nothing', () => {
        openScreenAs(admin);

        field('maxFileSizeMb').clear();
        field('maxFileSizeMb').type('0');
        part('save').click();

        part('status').should('contain.text', 'Some values are not valid. The settings are not saved.');
        cy.get('#sel-maxFileSizeMb-error').should('have.text', 'Type a whole number from 1 to 10240.');
        field('maxFileSizeMb').should('have.attr', 'aria-invalid', 'true');
        field('maxFileSizeMb').should('have.attr', 'aria-describedby', 'sel-maxFileSizeMb-hint sel-maxFileSizeMb-error');
        cy.focused().should('have.attr', 'id', 'sel-maxFileSizeMb');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.maxFileSizeMb).to.equal(original.maxFileSizeMb);
        });
    });

    it('shows the entry of a list that the server refuses', () => {
        openScreenAs(admin);

        field('trustedProxies').clear();
        field('trustedProxies').type('10.0.0.0/8{enter}proxy.local');
        part('save').click();

        cy.get('#sel-trustedProxies-error')
            .should('have.text', 'The entry “proxy.local” is not an address or a CIDR range.');
        cy.focused().should('have.attr', 'id', 'sel-trustedProxies');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.trustedProxies).to.deep.equal(original.trustedProxies);
        });
    });

    it('asks before it stops the record, and saves nothing when the user keeps the record on', () => {
        openScreenAs(admin);

        field('enabled').uncheck();
        part('save').click();

        part('confirm').should('contain.text', 'Stop the record of security events?');
        cy.focused().should('have.attr', 'data-sel-role', 'confirm-cancel');
        part('confirm-cancel').click();

        part('confirm').should('not.exist');
        part('save').should('be.visible');
        // A save that must not come has nothing to wait for.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.enabled).to.equal(true);
        });
        readLog(start).then(snapshot => {
            expect(eventsLike(parseEvents(snapshot), {eventType: 'AUDIT_LOG_SETTINGS_SAVED'})).to.have.length(0);
        });
    });

    it('stops the record when the user confirms, and the log names the user', () => {
        openScreenAs(admin);

        field('enabled').uncheck();
        part('save').click();
        part('confirm-stop').click();

        part('status').should('contain.text', 'The settings are saved.');
        field('enabled').should('not.be.checked');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.enabled).to.equal(false);
        });
        // The module applies the change in another thread: the save that turns the log on again
        // must find it off, and nothing shows that moment to a client.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        saveSettings({enabled: true});
        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            'detail.old.enabled': 'true',
            'detail.new.enabled': 'false'
        });
    });

    it('can be used with the keyboard only', () => {
        const days = (original.retentionDays || 0) + 5;
        openScreenAs(admin);

        field('retentionDays').focus();
        field('retentionDays').type(`{selectall}${days}{enter}`);

        part('status').should('contain.text', 'The settings are saved.');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.retentionDays).to.equal(days);
        });
    });

    it('shows no screen and no settings to a user who does not have the role', () => {
        openScreenAs(editor);

        // The page of Jahia must be there before the test says that the screen is not.
        cy.get('body', loadTimeout).should('not.be.empty');
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        cy.get('#sel-enabled').should('not.exist');
        cy.get('[data-sel-role="log-file"]').should('not.exist');
        cy.get('body').should('not.contain.text', 'security-events.log');
    });
});
