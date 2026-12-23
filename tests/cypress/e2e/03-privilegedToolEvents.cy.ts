import {createUser, deleteUser} from '@jahia/cypress';
import {currentLine, eventsLike, expectAbsentFromLog, findEvent, parseEvents, randomSecret, readLog} from '../utils/securityEvents';

describe('Provisioning API and Groovy console events', () => {
    const user = {username: 'siem-cy-tools', password: randomSecret()};
    const consolePath = '/modules/tools/groovyConsole.jsp';
    const provisioning = '/modules/api/provisioning';
    const scriptMarker = randomSecret();
    let start: number;

    const runWithGet = () => cy.request({
        url: consolePath,
        qs: {runScript: 'true', script: `"${scriptMarker}"`},
        followRedirect: false,
        failOnStatusCode: false,
        log: false
    });

    before(() => {
        createUser(user.username, user.password);
    });

    after(() => {
        deleteUser(user.username);
    });

    beforeEach(() => {
        currentLine().then(line => {
            start = line;
        });
    });

    it('records a call of the provisioning API by root', () => {
        cy.runProvisioningScript({script: [{karafCommand: 'log:log "security-event-log: Cypress"'}]});

        findEvent(start, {
            eventType: 'PROVISIONING_API_CALL',
            outcome: 'success',
            actor: 'root',
            path: provisioning,
            'detail.method': 'POST'
        });
    });

    it('records a call of the provisioning API that Jahia refuses, with the name of the user', () => {
        cy.request({
            method: 'POST',
            url: provisioning,
            auth: {user: user.username, pass: user.password},
            headers: {'Content-Type': 'application/json'},
            body: [{karafCommand: 'log:log "security-event-log: refused"'}],
            failOnStatusCode: false,
            log: false
        }).its('status').should('be.oneOf', [401, 403]);

        findEvent(start, {eventType: 'PROVISIONING_API_CALL', outcome: 'denied', actor: user.username});
    });

    it('records a script run that a client with no session asks of the Groovy console', () => {
        runWithGet().its('status').should('eq', 302);

        findEvent(start, {
            eventType: 'GROOVY_CONSOLE_EXECUTION',
            outcome: 'denied',
            reason: 'not_authenticated',
            'detail.method': 'GET'
        }).then(event => {
            expect(event.actor, 'actor').to.equal(undefined);
        });
    });

    it('records a script run that a user without the right asks of the Groovy console', () => {
        cy.login(user.username, user.password);

        runWithGet().its('status').should('eq', 302);

        findEvent(start, {
            eventType: 'GROOVY_CONSOLE_EXECUTION',
            outcome: 'denied',
            reason: 'not_authorized',
            actor: user.username
        });
    });

    it('records a script that root runs in the Groovy console, and not the view of the console', () => {
        cy.login();
        cy.request({url: consolePath, log: false}).then(page => {
            const token = /name="toolAccessToken" value="([^"]+)"/.exec(page.body);
            expect(token, 'the form token of the console').to.not.equal(null);

            cy.request({
                method: 'POST',
                url: consolePath,
                form: true,
                body: {toolAccessToken: token[1], runScript: 'true', script: `"${scriptMarker}"`},
                log: false
            }).its('body').should('contain', scriptMarker);
        });

        findEvent(start, {
            eventType: 'GROOVY_CONSOLE_EXECUTION',
            outcome: 'success',
            actor: 'root',
            'detail.method': 'POST'
        });
        readLog(start).then(snapshot => {
            const runs = eventsLike(parseEvents(snapshot), {eventType: 'GROOVY_CONSOLE_EXECUTION'});
            expect(runs, 'one event for the run, and none for the view').to.have.length(1);
        });
        expectAbsentFromLog({'the text of the script': scriptMarker});
    });
});
