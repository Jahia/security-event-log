import {createUser, deleteUser} from '@jahia/cypress';
import {currentLine, expectAbsentFromLog, findEvent, randomSecret} from '../utils/securityEvents';

describe('Login events', () => {
    const user = {username: 'siem-cy-login', password: randomSecret()};
    const wrongPassword = randomSecret();
    const unknownUser = 'siem-cy-nobody';
    const SHA_256 = /^[0-9a-f]{64}$/;
    let start: number;

    const postLogin = (username: string, password: string) =>
        cy.request({
            method: 'POST',
            url: '/cms/login',
            form: true,
            body: {username, password},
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

    it('records a wrong password with the name of the account and the address of the client', () => {
        postLogin(user.username, wrongPassword);

        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            outcome: 'failure',
            target: user.username,
            reason: 'bad_password',
            'detail.method': 'form'
        }).then(event => {
            expect(event.sourceIp, 'sourceIp').to.be.a('string').and.not.equal('');
            expect(event.context).to.equal('request');
        });
    });

    it('records a login with a name that Jahia does not know', () => {
        postLogin(unknownUser, wrongPassword);

        findEvent(start, {eventType: 'LOGIN_FAILURE', target: unknownUser, reason: 'unknown_user'});
    });

    it('records wrong credentials in a Basic authorization header', () => {
        cy.request({
            method: 'POST',
            url: '/modules/graphql',
            auth: {user: user.username, pass: wrongPassword},
            body: {query: '{__typename}'},
            failOnStatusCode: false,
            log: false
        });

        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            reason: 'credentials_rejected',
            target: user.username,
            'detail.method': 'basic'
        });
        expectAbsentFromLog({'the wrong password': wrongPassword});
    });

    it('records a Basic credential that Jahia rejects on a request of a signed-in user who is not an administrator', () => {
        cy.login(user.username, user.password);

        // The session gives the request a user, so the request works. The Basic credential was still rejected.
        cy.request({
            method: 'POST',
            url: '/modules/graphql',
            auth: {user: unknownUser, pass: wrongPassword},
            body: {query: '{__typename}'},
            failOnStatusCode: false,
            log: false
        });

        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            outcome: 'failure',
            reason: 'credentials_rejected',
            actor: user.username,
            target: unknownUser,
            'detail.method': 'basic'
        });
        expectAbsentFromLog({'the wrong password': wrongPassword});
    });

    it('records a Basic credential that Jahia rejects on a request that also signs in with the form', () => {
        // The valves of Jahia read the header first, then the form. The module records the two results.
        cy.request({
            method: 'POST',
            url: '/cms/login',
            form: true,
            auth: {user: unknownUser, pass: wrongPassword},
            body: {username: user.username, password: user.password},
            followRedirect: false,
            failOnStatusCode: false,
            log: false
        });

        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            reason: 'credentials_rejected',
            actor: user.username,
            target: unknownUser,
            'detail.method': 'basic'
        });
        findEvent(start, {eventType: 'LOGIN_SUCCESS', actor: user.username});
        expectAbsentFromLog({'the wrong password': wrongPassword});
    });

    it('records a rejected form and a header of another scheme that come in one request', () => {
        cy.request({
            method: 'POST',
            url: '/cms/login',
            form: true,
            body: {username: unknownUser, password: wrongPassword},
            auth: {bearer: randomSecret()},
            followRedirect: false,
            failOnStatusCode: false,
            log: false
        });

        findEvent(start, {eventType: 'LOGIN_FAILURE', target: unknownUser, 'detail.method': 'form'});
        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            reason: 'not_authenticated',
            target: null,
            'detail.method': 'bearer'
        });
    });

    it('says only that the request has no user for a header that the Basic valve of Jahia does not read', () => {
        const token = randomSecret();

        cy.request({
            method: 'POST',
            url: '/modules/graphql',
            headers: {Authorization: `Bearer ${token}`},
            body: {query: '{__typename}'},
            failOnStatusCode: false,
            log: false
        });

        findEvent(start, {
            eventType: 'LOGIN_FAILURE',
            reason: 'not_authenticated',
            target: null,
            'detail.method': 'bearer'
        });
        expectAbsentFromLog({'the token of the header': token});
    });

    it('records the login and the logout of a user who is not an administrator', () => {
        cy.login(user.username, user.password);

        findEvent(start, {eventType: 'LOGIN_SUCCESS', outcome: 'success', actor: user.username}).then(event => {
            expect(event.sessionRef, 'sessionRef').to.match(SHA_256);
        });
        cy.getCookie('JSESSIONID').then(cookie => {
            expectAbsentFromLog({'the session identifier': cookie.value});
        });

        cy.logout();

        findEvent(start, {eventType: 'LOGOUT', actor: user.username});
    });

    it('writes no password in the log', () => {
        postLogin(user.username, wrongPassword);
        findEvent(start, {eventType: 'LOGIN_FAILURE', target: user.username});

        expectAbsentFromLog({
            'the password of the user': user.password,
            'the wrong password': wrongPassword,
            'the password of root': Cypress.env('SUPER_USER_PASSWORD')
        });
    });
});
