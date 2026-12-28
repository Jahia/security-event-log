import React from 'react';
import {afterEach, describe, expect, it} from 'vitest';
import {render, screen, waitFor, within} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {MockedProvider} from '@apollo/client/testing';
import {GraphQLError} from 'graphql';
import {SettingsScreen} from './SettingsScreen';
import {GET_SETTINGS, SAVE_SETTINGS} from './settings.gql';
import {missingKeys} from '../test/setup';
import {loadMock, saveMock, SETTINGS, settingsError} from '../test/settingsFixture';

const show = mocks => render(
    <MockedProvider mocks={mocks}>
        <SettingsScreen/>
    </MockedProvider>
);

const field = name => document.getElementById(`sel-${name}`);
const errorOf = name => document.getElementById(`sel-${name}-error`);
const isOff = button => button.getAttribute('aria-disabled') === 'true';
const role = name => document.querySelector(`[data-sel-role="${name}"]`);
const loaded = () => screen.findByLabelText('Record the security events');
const type = async (user, name, text) => {
    await user.clear(field(name));
    if (text) {
        await user.type(field(name), text);
    }
};

afterEach(() => {
    expect(missingKeys, 'keys that the locale file does not hold').toEqual([]);
});

describe('the settings screen', () => {
    it('says that the settings load, then shows the stored values', async () => {
        show([loadMock()]);

        expect(screen.getByText('The settings are loading.')).toBeTruthy();
        expect((await loaded()).checked).toBe(true);
        expect(field('logFailedLoginName').checked).toBe(true);
        expect(field('maxFileSizeMb').value).toBe('50');
        expect(field('retentionDays').value).toBe('0');
        expect(field('maxTotalSizeMb').value).toBe('2048');
        expect(field('queueSize').value).toBe('10000');
        expect(field('clientIpHeader').value).toBe('');
        expect(field('trustedProxies').value).toBe('');
        expect(field('watchedRequests').value).toBe('PROVISIONING_API_CALL:POST:/modules/api/provisioning');
        expect(screen.queryByText('The settings are loading.')).toBeNull();
    });

    it('shows the file and its permissions as texts that the form cannot change', async () => {
        show([loadMock()]);
        await loaded();

        expect(role('log-file').textContent).toBe('/var/log/jahia/security-events.log');
        expect(role('file-permissions').textContent).toBe('rw-------');
        expect(role('file-access').textContent).toBe('Only the system account of Jahia can read the files.');
        // A screen reader reads one description as one text, with no pause between its parts.
        // The permissions and their note are two descriptions of the same term.
        expect(role('file-access').tagName).toBe('DD');
        expect(role('file-permissions').closest('dd').textContent).toBe('rw-------');
        expect(role('file-access').previousElementSibling).toBe(role('file-permissions').closest('dd'));
        expect(field('directory')).toBeNull();
        expect(field('fileName')).toBeNull();
        expect(field('filePermissions')).toBeNull();
    });

    it('says that the file is not known when the server gives no path', async () => {
        show([loadMock({...SETTINGS, logFile: null})]);
        await loaded();

        expect(role('log-file').textContent).toBe('Not known: the module has no folder for its file.');
    });

    it('names the keys whose stored value is not valid', async () => {
        show([loadMock({...SETTINGS, invalidKeys: ['queueSize', 'fileName']})]);
        await loaded();

        // A key that has a field takes the label of the field, and keeps its name in the file.
        expect(role('invalid-keys').textContent)
            .toContain('not valid for: Events that can wait for the disk (queueSize), fileName.');
    });

    it('gives each field a label, a hint and the limits of its number', async () => {
        show([loadMock()]);
        await loaded();

        const queue = screen.getByLabelText('Events that can wait for the disk');
        expect(queue.id).toBe('sel-queueSize');
        expect(document.getElementById(queue.getAttribute('aria-describedby')).textContent)
            .toContain('From 100 to 1000000.');
        expect(queue.getAttribute('aria-required')).toBe('true');
        expect(field('clientIpHeader').getAttribute('aria-required')).toBeNull();
        expect(screen.getAllByRole('heading', {level: 3}).map(heading => heading.textContent))
            .toEqual(['What the module records', 'Log files', 'Client address', 'Recorded requests']);
        // The texts are in English only, whatever the language of the page.
        expect(screen.getByRole('region', {name: 'Security event log'}).getAttribute('lang')).toBe('en');
    });

    it('sets the title of the page, and gives the old one back when it leaves', async () => {
        document.title = 'Before';
        const view = show([loadMock()]);
        await loaded();

        expect(document.title).toBe('Security event log - Jahia');
        view.unmount();
        expect(document.title).toBe('Before');
    });

    it('reports settings that cannot be read', async () => {
        show([{request: {query: GET_SETTINGS}, result: {errors: [new GraphQLError('Permission denied')]}}]);

        expect((await screen.findByRole('alert')).textContent).toContain('The settings cannot be read.');
        expect(field('enabled')).toBeNull();
    });

    it('reports an answer that holds no settings', async () => {
        show([{request: {query: GET_SETTINGS}, result: {data: {securityEventLog: null}}}]);

        expect((await screen.findByRole('alert')).textContent).toContain('The settings cannot be read.');
    });
});

describe('a save', () => {
    it('sends the values of the form, then shows the stored values', async () => {
        const user = userEvent.setup();
        const variables = {retentionDays: 90, clientIpHeader: 'X-Forwarded-For', trustedProxies: ['10.0.0.0/8', '::1']};
        const save = saveMock(variables, {changedKeys: ['retentionDays', 'clientIpHeader', 'trustedProxies']});
        const stored = {...SETTINGS, retentionDays: 90, clientIpHeader: 'X-Forwarded-For', trustedProxies: ['10.0.0.0/8', '::1']};
        show([loadMock(), save, loadMock(stored)]);
        await loaded();

        await type(user, 'retentionDays', ' 90 ');
        await type(user, 'clientIpHeader', 'X-Forwarded-For');
        await type(user, 'trustedProxies', '10.0.0.0/8, ::1');
        await user.click(role('save'));
        // The stored settings keep the files with no limit of age: 90 days can delete some.
        await user.click(role('confirm-save'));

        expect((await screen.findByText('The settings are saved.')).closest('output')).toBe(role('status'));
        expect(save.calls).toBe(1);
        await waitFor(() => expect(field('trustedProxies').value).toBe('10.0.0.0/8\n::1'));
        expect(field('retentionDays').value).toBe('90');
    });

    it('says that nothing changed when the server changed no key', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({}, {changedKeys: []}), loadMock()]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings already hold these values. Nothing changed.')).toBeTruthy();
    });

    it('refuses a number outside its limits before it calls the server', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await type(user, 'maxFileSizeMb', '0');
        await type(user, 'queueSize', 'many');
        await user.click(role('save'));

        expect(await screen.findByText('2 values are not valid. The settings are not saved.')).toBeTruthy();
        expect(field('maxFileSizeMb').getAttribute('aria-invalid')).toBe('true');
        expect(errorOf('maxFileSizeMb').textContent).toBe('Type a whole number from 1 to 10240.');
        // The error comes first in the description: a screen reader reads it before the long hint.
        expect(field('maxFileSizeMb').getAttribute('aria-describedby')).toBe('sel-maxFileSizeMb-error sel-maxFileSizeMb-hint');
        expect(errorOf('queueSize').textContent).toBe('Type a whole number from 100 to 1000000.');
        expect(document.activeElement).toBe(field('maxFileSizeMb'));
        expect(field('retentionDays').getAttribute('aria-invalid')).toBeNull();
        expect(errorOf('retentionDays')).toBeNull();
        // The field with the focus reads its error, so the error is no live region of its own.
        expect(errorOf('maxFileSizeMb').getAttribute('aria-live')).toBeNull();
    });

    it('refuses a header name that is not valid', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await type(user, 'clientIpHeader', 'X Forwarded');
        await user.click(role('save'));

        expect(errorOf('clientIpHeader').textContent).toContain('Type a header name');
        expect(document.activeElement).toBe(field('clientIpHeader'));
        expect(within(role('status')).getByText('1 value is not valid. The settings are not saved.')).toBeTruthy();
    });

    it('shows the entry that the server refuses, and gives it the focus', async () => {
        const user = userEvent.setup();
        const variables = {trustedProxies: ['proxy.local', '10.0.0.0/99'], watchedRequests: ['lower:GET:/x']};
        show([loadMock(), saveMock(variables, {
            saved: false,
            errors: [
                settingsError('trustedProxies', 'proxy.local'),
                settingsError('trustedProxies', '10.0.0.0/99'),
                settingsError('watchedRequests', 'lower:GET:/x')
            ]
        })]);
        await loaded();

        await type(user, 'trustedProxies', 'proxy.local, 10.0.0.0/99');
        await type(user, 'watchedRequests', 'lower:GET:/x');
        await user.click(role('save'));

        await waitFor(() => expect(errorOf('trustedProxies')).not.toBeNull());
        expect(errorOf('trustedProxies').textContent)
            .toContain('These 2 entries are not an address or a range of addresses: proxy.local, 10.0.0.0/99.');
        expect(errorOf('watchedRequests').textContent).toContain('This rule is not written NAME:METHOD:/path: lower:GET:/x.');
        await waitFor(() => expect(document.activeElement).toBe(field('trustedProxies')));
        expect(within(role('status')).getByText('2 values are not valid. The settings are not saved.')).toBeTruthy();
    });

    it('removes the message of an error when the user saves a valid value', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({queueSize: 500}, {changedKeys: ['queueSize']}), loadMock({...SETTINGS, queueSize: 500})]);
        await loaded();

        await type(user, 'queueSize', '0');
        await user.click(role('save'));
        expect(errorOf('queueSize')).not.toBeNull();

        // The error goes away as soon as the user changes the value.
        await type(user, 'queueSize', '500');
        expect(role('status').textContent).toBe('');
        expect(errorOf('queueSize')).toBeNull();
        expect(field('queueSize').getAttribute('aria-invalid')).toBeNull();
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(errorOf('queueSize')).toBeNull();
    });

    it('says that the settings are saved also when it cannot load them again', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({queueSize: 500}, {changedKeys: ['queueSize']})]);
        await loaded();

        await type(user, 'queueSize', '500');
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(field('queueSize').value).toBe('500');
        expect(screen.queryByRole('alert')).toBeNull();
    });

    it('reports a save that the server could not do', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({}, {saved: false, errors: []})]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings are not saved. Read the log of Jahia, then try again.')).toBeTruthy();
    });

    it('sends only the values that the user changed', async () => {
        const user = userEvent.setup();
        // Another administrator turned the log on after this form loaded: the form still shows it off.
        const stale = {...SETTINGS, enabled: false};
        const save = saveMock({queueSize: 500}, {changedKeys: ['queueSize']});
        show([loadMock(stale), save, loadMock({...SETTINGS, queueSize: 500})]);
        await loaded();

        await type(user, 'queueSize', '500');
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
        // The reload brings the value that the other administrator stored.
        await waitFor(() => expect(field('enabled').checked).toBe(true));
    });

    it('sends again a value that the file holds and that is not valid', async () => {
        const user = userEvent.setup();
        const save = saveMock({retentionDays: 0}, {changedKeys: ['retentionDays']});
        show([loadMock({...SETTINGS, invalidKeys: ['retentionDays', 'directory']}), save, loadMock()]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
    });

    it('keeps what the user types in another field while a save runs', async () => {
        const user = userEvent.setup();
        const save = saveMock({queueSize: 500}, {changedKeys: ['queueSize']});
        save.delay = 400;
        show([loadMock(), save, loadMock({...SETTINGS, queueSize: 500})]);
        await loaded();

        await type(user, 'queueSize', '500');
        await user.click(role('save'));
        await type(user, 'clientIpHeader', 'X-Real-IP');

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        await waitFor(() => expect(isOff(role('save'))).toBe(false));
        expect(field('clientIpHeader').value).toBe('X-Real-IP');
        expect(field('queueSize').value).toBe('500');
        expect(isOff(role('reset'))).toBe(false);
    });

    it('shows the stored text of a value after a save that changed nothing', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({maxFileSizeMb: 50}, {changedKeys: []}), loadMock()]);
        await loaded();

        await type(user, 'maxFileSizeMb', '050');
        await user.click(role('save'));

        expect(await screen.findByText('The settings already hold these values. Nothing changed.')).toBeTruthy();
        await waitFor(() => expect(field('maxFileSizeMb').value).toBe('50'));
        expect(isOff(role('reset'))).toBe(true);
    });

    it('compares the next change with the saved values when it cannot load them again', async () => {
        const user = userEvent.setup();
        const first = saveMock({retentionDays: 90}, {changedKeys: ['retentionDays']});
        const second = saveMock({retentionDays: 60}, {changedKeys: ['retentionDays']});
        // No mock answers the reload: it fails.
        show([loadMock(), first, second]);
        await loaded();

        await type(user, 'retentionDays', '90');
        await user.click(role('save'));
        await user.click(role('confirm-save'));
        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        // The saved values are the ones that "Undo" gives back: nothing is left to undo.
        await waitFor(() => expect(isOff(role('reset'))).toBe(true));

        // From 90 days to 60, the module can delete files: the screen asks.
        await type(user, 'retentionDays', '60');
        await user.click(role('save'));

        expect(role('confirm-delete')).not.toBeNull();
        expect(second.calls).toBe(0);
    });

    it('refuses a total size that is below the size of one file', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await type(user, 'maxTotalSizeMb', '10');
        await user.click(role('save'));

        expect(errorOf('maxTotalSizeMb').textContent)
            .toBe('Type 0 to set no limit, or a whole number up to 1048576 that is not lower than the largest size of one file.');
        expect(document.activeElement).toBe(field('maxTotalSizeMb'));
    });

    it('reports a save that got no answer', async () => {
        const user = userEvent.setup();
        show([loadMock(), {request: {query: SAVE_SETTINGS, variables: {}}, error: new Error('network')}]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings are not saved. Read the log of Jahia, then try again.')).toBeTruthy();
    });

    it('gives the loaded values back when the user undoes the changes', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();
        expect(isOff(role('reset'))).toBe(true);

        await type(user, 'queueSize', '0');
        await user.click(role('save'));
        expect(isOff(role('reset'))).toBe(false);
        await user.click(role('reset'));

        expect(field('queueSize').value).toBe('10000');
        expect(errorOf('queueSize')).toBeNull();
        expect(role('status').textContent).toBe('Your changes are undone. The form shows the saved settings.');
        // The button does nothing now, and it keeps the focus: the user does not lose their place.
        expect(isOff(role('reset'))).toBe(true);
        expect(role('reset').disabled).toBe(false);
        expect(document.activeElement).toBe(role('reset'));
        await user.click(role('reset'));
        expect(field('queueSize').value).toBe('10000');
    });

    it('announces again a message that is the same as the one before', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await type(user, 'queueSize', '0');
        await user.click(role('save'));
        const first = role('status').firstElementChild;
        await user.click(role('save'));

        // A screen reader announces a change of the region: the same text comes in a new element.
        expect(role('status').textContent).toBe('1 value is not valid. The settings are not saved.');
        expect(role('status').firstElementChild).not.toBe(first);
    });

    it('says that it saves, and keeps the focus on the save button', async () => {
        const user = userEvent.setup();
        const save = saveMock({}, {changedKeys: []});
        save.delay = 50;
        show([loadMock(), save, loadMock()]);
        await loaded();

        await user.click(role('save'));

        expect(role('status').textContent).toBe('The settings are being saved.');
        expect(isOff(role('save'))).toBe(true);
        expect(document.activeElement).toBe(role('save'));
        // A second click while the first save runs sends nothing.
        await user.click(role('save'));
        expect(await screen.findByText('The settings already hold these values. Nothing changed.')).toBeTruthy();
        expect(save.calls).toBe(1);
        expect(isOff(role('save'))).toBe(false);
    });
});

describe('a change that stops the record or deletes files', () => {
    it('asks the user before it saves, and saves nothing when the user goes back', async () => {
        const user = userEvent.setup();
        const save = saveMock({enabled: false}, {changedKeys: ['enabled']});
        show([loadMock(), save]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));

        const question = role('confirm');
        expect(within(question).getByText('Confirm this change')).toBeTruthy();
        expect(role('confirm-stop').textContent).toContain('the module records no event');
        expect(role('confirm-delete')).toBeNull();
        // A fieldset is a group for a screen reader, and the title of the question names it.
        expect(question.tagName).toBe('FIELDSET');
        expect(question.getAttribute('aria-labelledby')).toBe('sel-confirm-title');
        expect(document.activeElement).toBe(role('confirm-cancel'));
        // The button with the focus reads the question and its reason.
        expect(role('confirm-cancel').getAttribute('aria-describedby')).toBe('sel-confirm-title sel-confirm-text');
        expect(role('save').closest('[hidden]')).not.toBeNull();

        await user.click(role('confirm-cancel'));

        expect(role('confirm')).toBeNull();
        expect(save.calls).toBe(0);
        expect(field('enabled').checked).toBe(false);
        expect(role('status').textContent).toBe('Nothing is saved. Your changes are still in the form.');
        expect(role('save').closest('[hidden]')).toBeNull();
        expect(document.activeElement).toBe(role('save'));
    });

    it('saves when the user confirms, and gives the focus to the save button', async () => {
        const user = userEvent.setup();
        const save = saveMock({enabled: false}, {changedKeys: ['enabled']});
        show([loadMock(), save, loadMock({...SETTINGS, enabled: false})]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));
        await user.click(role('confirm-save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
        expect(role('confirm')).toBeNull();
        expect(document.activeElement).toBe(role('save'));
    });

    it('asks before a save that lets the module delete log files', async () => {
        const user = userEvent.setup();
        const save = saveMock({retentionDays: 9}, {changedKeys: ['retentionDays']});
        show([loadMock(), save, loadMock({...SETTINGS, retentionDays: 9})]);
        await loaded();

        await type(user, 'retentionDays', '9');
        await user.click(role('save'));

        expect(role('confirm-delete').textContent).toContain('A deleted file cannot be restored.');
        expect(role('confirm-stop')).toBeNull();
        expect(save.calls).toBe(0);

        await user.click(role('confirm-save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
    });

    it('sends nothing when the user presses Enter in a field while the question is open', async () => {
        const user = userEvent.setup();
        const save = saveMock({enabled: false}, {changedKeys: ['enabled']});
        show([loadMock(), save]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));
        field('retentionDays').focus();
        await user.keyboard('{Enter}');

        expect(role('confirm')).not.toBeNull();
        expect(save.calls).toBe(0);
    });

    it('asks nothing when the record is already off', async () => {
        const user = userEvent.setup();
        const off = {...SETTINGS, enabled: false};
        const save = saveMock({queueSize: 500}, {changedKeys: ['queueSize']});
        show([loadMock(off), save, loadMock({...off, queueSize: 500})]);
        await screen.findByLabelText('Record the security events');

        await type(user, 'queueSize', '500');
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
    });

    it('takes the question away when the user changes a value', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));
        expect(role('confirm')).not.toBeNull();
        await user.click(field('enabled'));

        expect(role('confirm')).toBeNull();
        expect(role('save').closest('[hidden]')).toBeNull();
    });
});
