import {addNode, createUser, deleteNode, deleteUser, grantRoles} from '@jahia/cypress';
import {currentLine, eventsLike, findEvent, parseEvents, randomSecret, readLog} from '../utils/securityEvents';
import {
    editableValues,
    PID,
    readSettings,
    restoreSettings,
    ROLE,
    saveSettings,
    SCREEN_URL,
    SettingsChange
} from '../utils/settings';

describe('The administration screen of the settings', () => {
    // The user root passes every access check of Jahia, so two other users prove the permission.
    const admin = {username: 'siem-cy-screen-admin', password: randomSecret()};
    // This user can open the administration of Jahia, and does not have the permission of the module.
    const viewer = {username: 'siem-cy-screen-viewer', password: randomSecret()};
    const editor = {username: 'siem-cy-screen-none', password: randomSecret()};
    const viewRole = 'siem-cy-administration-only';
    const menuEntry = '[role="treeitem"]';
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
        createUser(viewer.username, viewer.password);
        grantRoles('/', [ROLE], admin.username, 'USER');
        addNode({
            parentPathOrId: '/roles',
            name: viewRole,
            primaryNodeType: 'jnt:role',
            properties: [
                {name: 'j:permissionNames', values: ['administrationAccess']},
                {name: 'j:roleGroup', value: 'server-role'},
                {name: 'j:nodeTypes', values: ['rep:root']},
                {name: 'j:privilegedAccess', value: 'true', type: 'BOOLEAN'}
            ]
        });
        grantRoles('/', [viewRole], viewer.username, 'USER');
    });

    after(() => {
        cy.apolloClient();
        restoreSettings(original);
        deleteUser(admin.username);
        deleteUser(editor.username);
        deleteUser(viewer.username);
        deleteNode(`/roles/${viewRole}`);
    });

    beforeEach(() => {
        cy.apolloClient();
        restoreSettings(original);
        currentLine().then(line => {
            start = line;
        });
    });

    it('shows the stored settings to a user who has the role', () => {
        openScreenAs(admin);

        cy.contains('h2', 'Security event log', loadTimeout).should('be.visible');
        cy.title().should('contain', 'Security event log');
        cy.contains(menuEntry, 'Security event log').should('be.visible');
        field('enabled').should('be.checked');
        field('retentionDays').should('have.value', String(original.retentionDays));
        field('queueSize').should('have.value', String(original.queueSize));
        field('watchedRequests').invoke('val').should('equal', original.watchedRequests.join('\n'));
        part('log-file')
            .invoke('text')
            .should('match', /\/security-events\.log$/);
        part('file-permissions').should('have.text', 'rw-------');
        // The folder, the name and the permissions of the file have no field.
        cy.get('#sel-directory, #sel-fileName, #sel-filePermissions').should('not.exist');
        // Each field has a label, and its hint is its description.
        cy.get('label[for="sel-retentionDays"]').should('have.text', 'Days that an old file is kept');
        field('retentionDays').should('have.attr', 'aria-describedby', 'sel-retentionDays-hint');
        cy.get('#sel-retentionDays-hint').should('contain.text', 'From 0 to 36500.');
    });

    it('saves a change, says so, and the log records it with the user', () => {
        const size = original.queueSize + 11;
        openScreenAs(admin);

        field('queueSize').clear();
        field('queueSize').type(String(size));
        part('save').click();

        part('status').should('contain.text', 'The settings are saved.');
        field('queueSize').should('have.value', String(size));
        // The save button keeps the focus, so a keyboard user does not lose their place.
        cy.focused().should('have.attr', 'data-sel-role', 'save');
        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            target: PID,
            'detail.old.queueSize': String(original.queueSize),
            'detail.new.queueSize': String(size)
        }).then(event => {
            expect(event.detail.changedKeys).to.deep.equal(['queueSize']);
        });
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.queueSize).to.equal(size);
        });
    });

    it('names a value that is not valid, moves to its field, and saves nothing', () => {
        openScreenAs(admin);

        field('maxFileSizeMb').clear();
        field('maxFileSizeMb').type('0');
        part('save').click();

        part('status').should('have.text', '1 value is not valid. The settings are not saved.');
        cy.get('#sel-maxFileSizeMb-error').should('have.text', 'Type a whole number from 1 to 10240.');
        field('maxFileSizeMb').should('have.attr', 'aria-invalid', 'true');
        field('maxFileSizeMb').should(
            'have.attr',
            'aria-describedby',
            'sel-maxFileSizeMb-error sel-maxFileSizeMb-hint'
        );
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

        cy.get('#sel-trustedProxies-error').should(
            'contain.text',
            'This entry is not an address or a range of addresses: proxy.local.'
        );
        cy.focused().should('have.attr', 'id', 'sel-trustedProxies');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.trustedProxies).to.deep.equal(original.trustedProxies);
        });
    });

    it('asks before it stops the record, and saves nothing when the user goes back', () => {
        openScreenAs(admin);

        field('enabled').uncheck();
        part('save').click();

        part('confirm').should('contain.text', 'Confirm this change');
        part('confirm-stop').should('contain.text', 'the module records no event');
        part('save').should('not.be.visible');
        cy.focused().should('have.attr', 'data-sel-role', 'confirm-cancel');
        part('confirm-cancel').click();

        part('confirm').should('not.exist');
        part('save').should('be.visible');
        part('status').should('have.text', 'Nothing is saved. Your changes are still in the form.');
        cy.focused().should('have.attr', 'data-sel-role', 'save');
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
        part('confirm-save').click();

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

    it('asks before a save that lets the module delete log files, and records the save', () => {
        const megabytes = Math.max(1, Math.floor(original.maxTotalSizeMb / 2));
        openScreenAs(admin);

        field('maxTotalSizeMb').clear();
        field('maxTotalSizeMb').type(String(megabytes));
        part('save').click();

        part('confirm-delete').should('contain.text', 'A deleted file cannot be restored.');
        part('confirm-stop').should('not.exist');
        part('confirm-save').click();

        part('status').should('contain.text', 'The settings are saved.');
        findEvent(start, {
            eventType: 'AUDIT_LOG_SETTINGS_SAVED',
            actor: admin.username,
            'detail.old.maxTotalSizeMb': String(original.maxTotalSizeMb),
            'detail.new.maxTotalSizeMb': String(megabytes)
        });
    });

    it('can be used with the keyboard only', () => {
        const size = original.queueSize + 5;
        openScreenAs(admin);

        field('queueSize').focus();
        field('queueSize').type(`{selectall}${size}{enter}`);

        part('status').should('contain.text', 'The settings are saved.');
        // The focus stays in the field where the user pressed Enter.
        cy.focused().should('have.attr', 'id', 'sel-queueSize');
        cy.apolloClient();
        readSettings().then(answer => {
            expect(answer.value.queueSize).to.equal(size);
        });
    });

    it('shows the whole form in a column of 320 pixels, with no scroll to the side', () => {
        const column = () => cy.get('#sel-title').parent();
        openScreenAs(admin);
        field('watchedRequests').should('exist');

        // The menus of Jahia keep their width. The window leaves a column of 320 pixels to the screen.
        column().then(container => {
            cy.viewport(Math.ceil(container[0].getBoundingClientRect().left) + 320, 640);
        });

        column().should(container => {
            expect(container[0].clientWidth, 'width that Jahia leaves to the screen').to.be.within(200, 320);
            expect(container[0].scrollWidth, 'width of the content').to.be.at.most(container[0].clientWidth);
        });
        part('save').scrollIntoView();
        part('save').should('be.visible');
    });

    it('shows no screen and no menu entry to a user who can open the administration without the role', () => {
        cy.login(viewer.username, viewer.password);
        cy.visit('/jahia/administration');

        // The menu of the administration is there, so the absence of the entry is not an empty page.
        cy.contains(menuEntry, 'Configuration', loadTimeout).should('be.visible');
        cy.contains(menuEntry, 'Security event log').should('not.exist');

        cy.visit(SCREEN_URL, {failOnStatusCode: false});
        cy.contains(menuEntry, 'Configuration', loadTimeout).should('be.visible');
        // eslint-disable-next-line cypress/no-unnecessary-waiting
        cy.wait(settleMs);
        cy.get('#sel-enabled').should('not.exist');
        cy.get('[data-sel-role="log-file"]').should('not.exist');
        cy.get('body').should('not.contain.text', 'security-events.log');

        cy.apolloClient(viewer);
        readSettings().then(answer => {
            expect(answer.value, 'settings').to.equal(null);
        });
    });

    it('refuses the administration to a user who has no role', () => {
        cy.login(editor.username, editor.password);

        cy.request({url: SCREEN_URL, failOnStatusCode: false}).then(response => {
            expect(response.status).to.equal(403);
            expect(response.body).to.not.contain('security-events.log');
        });
    });
});
