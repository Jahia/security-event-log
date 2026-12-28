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
        findEvent(suiteStart, {eventType: 'GROUP_MEMBER_ADDED', target: group, 'detail.memberName': user.username}).then(event => {
            // The member comes from the reference of the member node, which names the node of the user.
            expect(event.detail.member, 'member').to.match(new RegExp(`^/users/.*/${user.username}$`));
            expect(event.detail.nameMismatch, 'the name of the node agrees with its reference').to.equal(undefined);
            expect(event.detail.insideUserNode, 'a group at its usual place has no mark').to.equal(undefined);
            expect(event.detail.unusualPlace, 'a member at its usual place has no mark').to.equal(undefined);
        });
    });

    it('gives the principal that Jahia applies when the name of a node says another one', () => {
        const nodeName = 'siem-cy-other-name';
        const entry = `GRANT_u_${nodeName}`;

        cy.executeGroovy('groovy/writeAccessNodes.groovy', {
            USER_NAME: user.username,
            GROUP_NAME: group,
            SITE_KEY: site,
            NODE_NAME: nodeName
        });

        findEvent(start, {
            eventType: 'GROUP_MEMBER_ADDED',
            target: group,
            'detail.memberName': user.username,
            'detail.memberNode': `/${nodeName}`,
            'detail.nameMismatch': 'true'
        });
        findEvent(start, {
            eventType: 'ACL_ENTRY_ADDED',
            target: user.username,
            site,
            'detail.entry': entry,
            'detail.nameMismatch': 'true'
        }).then(event => {
            expect(event.detail.principalType).to.equal('user');
            expect(event.detail.aceType).to.equal('GRANT');
            expect(event.detail.roles).to.deep.equal(['reader']);
        });
        // Each user can write below their own node: a group there is no group that Jahia uses.
        findEvent(start, {
            eventType: 'GROUP_CREATED',
            target: 'administrators',
            'detail.insideUserNode': 'true',
            'detail.unusualPlace': 'true'
        });

        cy.executeGroovy('groovy/removeNode.groovy', {NODE_PATH: `/sites/${site}/j:acl/${entry}`});

        // The node is gone: the line gives what its name says, and tells it.
        findEvent(start, {
            eventType: 'ACL_ENTRY_REMOVED',
            site,
            'detail.entry': entry,
            'detail.principalVerified': 'false'
        });
    });

    it('records a role that an administrator grants, then revokes', () => {
        const entry = `GRANT_u_${user.username}`;
        grantRoles(`/sites/${site}`, ['editor'], user.username, 'USER');

        findEvent(start, {
            eventType: 'ACL_ENTRY_ADDED',
            actor: 'root',
            target: user.username,
            site,
            'detail.entry': entry
        }).then(event => {
            // The roles are a JSON array: a role name with a comma stays one role.
            expect(event.detail.roles).to.deep.equal(['editor']);
            expect(event.detail.derived, 'a real entry is not marked as derived').to.equal(undefined);
            // The principal and the type come from the properties of the entry.
            expect(event.detail.principalType).to.equal('user');
            expect(event.detail.aceType).to.equal('GRANT');
            expect(event.detail.nameMismatch, 'the name of the entry agrees with its properties').to.equal(undefined);
        });

        // Jahia makes other entries from this one, for the external permissions of the role.
        // Their properties name the same user, so their lines do too.
        findEvent(start, {
            eventType: 'ACL_ENTRY_ADDED',
            target: user.username,
            'detail.derived': 'true',
            'detail.principalType': 'user'
        });

        revokeRoles(`/sites/${site}`, ['editor'], user.username, 'USER');

        findEvent(start, {eventType: 'ACL_ENTRY_REMOVED', actor: 'root', target: user.username, site, 'detail.entry': entry});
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
            target: user.username
        }).then(event => {
            expect(event.detail.properties).to.be.an('array').that.includes('j:firstName');
            expect(event.detail.unusualPlace, 'a user at their usual place has no mark').to.equal(undefined);
        });
        expectAbsentFromLog({'the value of the property': firstName});

        cy.apolloClient();
        revokeRoles(`/sites/${site}`, ['editor'], user.username, 'USER');
    });

    it('names a sign-in property that a user writes on their own node', () => {
        grantRoles(`/sites/${site}`, ['editor'], user.username, 'USER');
        getUserPath(user.username).then(result => {
            const path: string = result.data.admin.userAdmin.user.node.path;
            cy.apolloClient(user);
            setNodeProperty(path, 'j:invalidateSessionTime', '0', 'en');
        });

        findEvent(start, {eventType: 'USER_UPDATED', actor: user.username, target: user.username}).then(event => {
            expect(event.detail.properties).to.be.an('array').that.includes('j:invalidateSessionTime');
        });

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
