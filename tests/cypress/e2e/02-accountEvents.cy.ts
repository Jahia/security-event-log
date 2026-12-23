import {
    addUserToGroup,
    createGroup,
    createUser,
    deleteGroup,
    deleteUser,
    getUserPath,
    grantRoles,
    revokeRoles,
    setNodeProperty
} from '@jahia/cypress';
import {currentLine, expectAbsentFromLog, findEvent, randomSecret} from '../utils/securityEvents';

describe('User, group and access right events', () => {
    const user = {username: 'siem-cy-account', password: randomSecret()};
    const group = 'siem-cy-group';
    const site = 'systemsite';
    const firstName = randomSecret();
    let suiteStart: number;
    let start: number;

    before(() => {
        currentLine().then(line => {
            suiteStart = line;
        });
        createUser(user.username, user.password);
        createGroup(group);
        addUserToGroup(user.username, group);
    });

    after(() => {
        cy.apolloClient();
        deleteGroup(group);
        deleteUser(user.username);
    });

    beforeEach(() => {
        cy.apolloClient();
        currentLine().then(line => {
            start = line;
        });
    });

    it('records a new user with the administrator who created it', () => {
        findEvent(suiteStart, {
            eventType: 'USER_CREATED',
            actor: 'root',
            target: user.username,
            context: 'request'
        }).then(event => {
            expect(event.path, 'path').to.match(new RegExp(`^/users/.*/${user.username}$`));
        });
    });

    it('records a new group and its new member', () => {
        findEvent(suiteStart, {eventType: 'GROUP_CREATED', actor: 'root', target: group});
        findEvent(suiteStart, {eventType: 'GROUP_MEMBER_ADDED', target: group, 'detail.memberName': user.username});
    });

    it('records a role that an administrator grants, then revokes', () => {
        grantRoles(`/sites/${site}`, ['editor'], user.username, 'USER');

        findEvent(start, {
            eventType: 'ACL_ENTRY_ADDED',
            actor: 'root',
            target: user.username,
            site,
            'detail.roles': 'editor'
        });

        revokeRoles(`/sites/${site}`, ['editor'], user.username, 'USER');

        findEvent(start, {eventType: 'ACL_ENTRY_REMOVED', actor: 'root', target: user.username, site});
    });

    it('names a user who is not an administrator as the actor of a change of their own profile', () => {
        grantRoles(`/sites/${site}`, ['editor'], user.username, 'USER');
        getUserPath(user.username).then(result => {
            const path: string = result.data.admin.userAdmin.user.node.path;
            // The Apollo client decides who acts: without this line the change is the one of root.
            cy.apolloClient(user);
            setNodeProperty(path, 'j:firstName', firstName, 'en');
        });

        findEvent(start, {
            eventType: 'USER_UPDATED',
            actor: user.username,
            target: user.username,
            'detail.properties': 'j:firstName'
        });
        expectAbsentFromLog({'the value of the property': firstName});

        cy.apolloClient();
        revokeRoles(`/sites/${site}`, ['editor'], user.username, 'USER');
    });

    it('records the end of a user', () => {
        const shortLived = 'siem-cy-short-lived';
        createUser(shortLived, randomSecret());

        deleteUser(shortLived);

        findEvent(start, {eventType: 'USER_DELETED', actor: 'root', target: shortLived});
    });
});
