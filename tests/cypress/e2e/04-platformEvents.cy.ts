import {currentLine, expectAbsentFromLog, findEvent, randomSecret} from '../utils/securityEvents';

describe('Configuration, module and external events', () => {
    const pid = 'org.jahia.community.securityeventlog.cypress';
    // A module of every Jahia image that no test of this suite needs.
    const moduleName = 'tags';
    const settleMs = 2000;
    let start: number;

    const provision = (yaml: string) => cy.runProvisioningScript({
        script: {fileContent: yaml, type: 'application/yaml'}
    });

    beforeEach(() => {
        currentLine().then(line => {
            start = line;
        });
    });

    it('records a change and a removal of an OSGi configuration, without its values', () => {
        const value = randomSecret();

        provision(`- editConfiguration: "${pid}"\n  properties:\n    note: "${value}"\n`);

        findEvent(start, {eventType: 'OSGI_CONFIG_UPDATED', actor: 'root', target: pid, source: 'osgi'});
        expectAbsentFromLog({'the value of the configuration': value});

        // Jahia writes the file of the configuration a moment after the change, and a removal before
        // that moment makes Jahia log errors. Nothing shows the end of the write to a client.
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        cy.executeGroovy('groovy/deleteConfiguration.groovy', {CONFIG_PID: pid});

        findEvent(start, {eventType: 'OSGI_CONFIG_DELETED', target: pid});
    });

    it('records a module that an administrator stops, then starts', () => {
        provision(`- stopBundle: "${moduleName}"\n`);

        findEvent(start, {eventType: 'MODULE_STOPPED', actor: 'root', target: moduleName, source: 'osgi'});

        provision(`- startBundle: "${moduleName}"\n`);

        findEvent(start, {eventType: 'MODULE_STARTED', actor: 'root', target: moduleName, source: 'osgi'});
    });

    it('records an event of another module, and drops what the contract of the topic refuses', () => {
        const secret = randomSecret();
        const rawSession = randomSecret().toUpperCase();
        const query = randomSecret();

        cy.executeGroovy('groovy/postExternalEvent.groovy', {
            EVENT_TYPE: 'CYPRESS_EXTERNAL_EVENT',
            ACTOR_NAME: 'siem-cy-producer',
            TARGET_NAME: 'siem-cy-target',
            RAW_SESSION_ID: rawSession,
            SECRET_VALUE: secret,
            QUERY_VALUE: query
        });

        findEvent(start, {
            eventType: 'CYPRESS_EXTERNAL_EVENT',
            source: 'eventadmin',
            actor: 'siem-cy-producer',
            target: 'siem-cy-target',
            outcome: 'denied',
            path: '/cms/reset',
            sessionRef: null,
            'detail.factor': 'totp'
        }).then(event => {
            const ignored = String(event.detail.ignoredProperties).split(',');
            expect(ignored).to.include.members(['sessionRef', 'password', 'request']);
        });
        expectAbsentFromLog({
            'the secret of the event': secret,
            'the raw session identifier': rawSession,
            'the query of the path': query
        });
    });

    it('refuses an event of another module that takes a name of the log itself', () => {
        cy.executeGroovy('groovy/postExternalEvent.groovy', {
            EVENT_TYPE: 'AUDIT_LOG_STOPPED',
            ACTOR_NAME: 'siem-cy-forger',
            TARGET_NAME: 'siem-cy-target',
            RAW_SESSION_ID: 'none',
            SECRET_VALUE: 'none',
            QUERY_VALUE: 'none'
        });
        // The event that follows proves that the module read the topic after the forged event.
        cy.executeGroovy('groovy/postExternalEvent.groovy', {
            EVENT_TYPE: 'CYPRESS_AFTER_FORGERY',
            ACTOR_NAME: 'siem-cy-producer',
            TARGET_NAME: 'siem-cy-target',
            RAW_SESSION_ID: 'none',
            SECRET_VALUE: 'none',
            QUERY_VALUE: 'none'
        });

        findEvent(start, {eventType: 'CYPRESS_AFTER_FORGERY'});
        expectAbsentFromLog({'the name of the forger': 'siem-cy-forger'});
    });
});
