import React from 'react';
import {afterEach, describe, expect, it} from 'vitest';
import {render, screen, waitFor, within} from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import {MockedProvider} from '@apollo/client/testing';
import {GraphQLError} from 'graphql';
import {SettingsScreen} from './SettingsScreen';
import {GET_SETTINGS, SAVE_SETTINGS} from './settings.gql';
import {missingKeys} from '../test/setup';
import {loadMock, saveMock, SETTINGS, settingsError, VARIABLES} from '../test/settingsFixture';

const show = mocks => render(
    <MockedProvider mocks={mocks}>
        <SettingsScreen/>
    </MockedProvider>
);

const field = name => document.getElementById(`sel-${name}`);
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
        show([loadMock({...SETTINGS, invalidKeys: ['queueSize', 'trustedProxies']})]);
        await loaded();

        expect(screen.getByText(/not valid for: queueSize, trustedProxies\./)).toBeTruthy();
    });

    it('gives each field a label, a hint and the limits of its number', async () => {
        show([loadMock()]);
        await loaded();

        const queue = screen.getByLabelText('Events that can wait for the disk');
        expect(queue.id).toBe('sel-queueSize');
        expect(document.getElementById(queue.getAttribute('aria-describedby')).textContent)
            .toContain('From 1 to 1000000.');
        expect(screen.getAllByRole('heading', {level: 3}).map(heading => heading.textContent))
            .toEqual(['Record', 'Log files', 'Client address', 'Recorded requests']);
    });

    it('sets the title of the page, and gives the old one back when it leaves', async () => {
        document.title = 'Before';
        const view = show([loadMock()]);
        await loaded();

        expect(document.title).toBe('Security event log - Jahia Administration');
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
        const variables = {...VARIABLES, retentionDays: 90, clientIpHeader: 'X-Forwarded-For', trustedProxies: ['10.0.0.0/8', '::1']};
        const save = saveMock(variables, {changedKeys: ['retentionDays', 'clientIpHeader', 'trustedProxies']});
        const stored = {...SETTINGS, retentionDays: 90, clientIpHeader: 'X-Forwarded-For', trustedProxies: ['10.0.0.0/8', '::1']};
        show([loadMock(), save, loadMock(stored)]);
        await loaded();

        await type(user, 'retentionDays', ' 90 ');
        await type(user, 'clientIpHeader', 'X-Forwarded-For');
        await type(user, 'trustedProxies', '10.0.0.0/8, ::1');
        await user.click(role('save'));

        expect((await screen.findByText('The settings are saved.')).closest('[role="status"]')).toBeTruthy();
        expect(save.calls).toBe(1);
        await waitFor(() => expect(field('trustedProxies').value).toBe('10.0.0.0/8\n::1'));
        expect(field('retentionDays').value).toBe('90');
    });

    it('says that nothing changed when the server changed no key', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock(VARIABLES, {changedKeys: []}), loadMock()]);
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

        expect(await screen.findByText('Some values are not valid. The settings are not saved.')).toBeTruthy();
        expect(field('maxFileSizeMb').getAttribute('aria-invalid')).toBe('true');
        expect(document.getElementById('sel-maxFileSizeMb-error').textContent).toBe('Type a whole number from 1 to 10240.');
        expect(field('maxFileSizeMb').getAttribute('aria-describedby')).toContain('sel-maxFileSizeMb-error');
        expect(document.getElementById('sel-queueSize-error').textContent).toBe('Type a whole number from 1 to 1000000.');
        expect(document.activeElement).toBe(field('maxFileSizeMb'));
        expect(field('retentionDays').getAttribute('aria-invalid')).toBeNull();
    });

    it('refuses a header name that is not valid', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();

        await type(user, 'clientIpHeader', 'X Forwarded');
        await user.click(role('save'));

        expect(document.getElementById('sel-clientIpHeader-error').textContent).toContain('Type a header name');
        expect(document.activeElement).toBe(field('clientIpHeader'));
    });

    it('shows the entry that the server refuses, and gives it the focus', async () => {
        const user = userEvent.setup();
        const variables = {...VARIABLES, trustedProxies: ['proxy.local'], watchedRequests: ['lower:GET:/x']};
        show([loadMock(), saveMock(variables, {
            saved: false,
            errors: [settingsError('trustedProxies', 'proxy.local'), settingsError('watchedRequests', 'lower:GET:/x')]
        })]);
        await loaded();

        await type(user, 'trustedProxies', 'proxy.local');
        await type(user, 'watchedRequests', 'lower:GET:/x');
        await user.click(role('save'));

        expect(await screen.findByText('The entry “proxy.local” is not an address or a CIDR range.')).toBeTruthy();
        expect(document.getElementById('sel-watchedRequests-error').textContent).toContain('The rule “lower:GET:/x” is not written');
        expect(document.activeElement).toBe(field('trustedProxies'));
        expect(within(role('status')).getByText('Some values are not valid. The settings are not saved.')).toBeTruthy();
    });

    it('removes the message of an error when the user saves a valid value', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({...VARIABLES, queueSize: 5}, {changedKeys: ['queueSize']}), loadMock({...SETTINGS, queueSize: 5})]);
        await loaded();

        await type(user, 'queueSize', '0');
        await user.click(role('save'));
        expect(document.getElementById('sel-queueSize-error').textContent).not.toBe('');

        await type(user, 'queueSize', '5');
        expect(role('status').textContent).toBe('');
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(document.getElementById('sel-queueSize-error').textContent).toBe('');
    });

    it('says that the settings are saved also when it cannot load them again', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock({...VARIABLES, queueSize: 5}, {changedKeys: ['queueSize']})]);
        await loaded();

        await type(user, 'queueSize', '5');
        await user.click(role('save'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(field('queueSize').value).toBe('5');
        expect(screen.queryByRole('alert')).toBeNull();
    });

    it('reports a save that the server could not do', async () => {
        const user = userEvent.setup();
        show([loadMock(), saveMock(VARIABLES, {saved: false, errors: []})]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings are not saved. Read the log of Jahia, then try again.')).toBeTruthy();
    });

    it('reports a save that got no answer', async () => {
        const user = userEvent.setup();
        show([loadMock(), {request: {query: SAVE_SETTINGS, variables: VARIABLES}, error: new Error('network')}]);
        await loaded();

        await user.click(role('save'));

        expect(await screen.findByText('The settings are not saved. Read the log of Jahia, then try again.')).toBeTruthy();
    });

    it('gives the loaded values back when the user undoes the changes', async () => {
        const user = userEvent.setup();
        show([loadMock()]);
        await loaded();
        expect(role('reset').disabled).toBe(true);

        await type(user, 'queueSize', '0');
        await user.click(role('save'));
        await user.click(role('reset'));

        expect(field('queueSize').value).toBe('10000');
        expect(document.getElementById('sel-queueSize-error').textContent).toBe('');
        expect(role('status').textContent).toBe('');
        expect(role('reset').disabled).toBe(true);
    });
});

describe('a change that stops the record', () => {
    it('asks the user before it saves, and saves nothing when the user keeps the record on', async () => {
        const user = userEvent.setup();
        const save = saveMock({...VARIABLES, enabled: false}, {changedKeys: ['enabled']});
        show([loadMock(), save]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));

        const question = role('confirm');
        expect(within(question).getByText('Stop the record of security events?')).toBeTruthy();
        expect(question.getAttribute('role')).toBe('group');
        expect(document.activeElement).toBe(role('confirm-cancel'));
        expect(role('save')).toBeNull();

        await user.click(role('confirm-cancel'));

        expect(role('confirm')).toBeNull();
        expect(save.calls).toBe(0);
        expect(field('enabled').checked).toBe(false);
    });

    it('saves when the user confirms', async () => {
        const user = userEvent.setup();
        const save = saveMock({...VARIABLES, enabled: false}, {changedKeys: ['enabled']});
        show([loadMock(), save, loadMock({...SETTINGS, enabled: false})]);
        await loaded();

        await user.click(field('enabled'));
        await user.click(role('save'));
        await user.click(role('confirm-stop'));

        expect(await screen.findByText('The settings are saved.')).toBeTruthy();
        expect(save.calls).toBe(1);
        expect(role('confirm')).toBeNull();
    });

    it('asks nothing when the record is already off', async () => {
        const user = userEvent.setup();
        const off = {...SETTINGS, enabled: false};
        const save = saveMock({...VARIABLES, enabled: false, queueSize: 5}, {changedKeys: ['queueSize']});
        show([loadMock(off), save, loadMock({...off, queueSize: 5})]);
        await screen.findByLabelText('Record the security events');

        await type(user, 'queueSize', '5');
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
        expect(role('save')).not.toBeNull();
    });
});
