import {describe, expect, it} from 'vitest';
import {
    FIELD_ORDER,
    firstInvalidField,
    isDirty,
    isStopping,
    permissionAccess,
    riskyChanges,
    limitsByKey,
    serverErrors,
    splitList,
    toForm,
    rebase,
    storedForm,
    toVariables,
    validate
} from './form';

const SETTINGS = {
    enabled: true,
    directory: '',
    fileName: 'security-events.log',
    filePermissions: 'rw-------',
    logFile: '/var/log/jahia/security-events.log',
    maxFileSizeMb: 50,
    retentionDays: 0,
    maxTotalSizeMb: 2048,
    queueSize: 10000,
    clientIpHeader: '',
    trustedProxies: ['10.0.0.0/8', '::1'],
    watchedRequests: ['PROVISIONING_API_CALL:POST:/modules/api/provisioning'],
    logFailedLoginName: true,
    invalidKeys: [],
    limits: [
        {key: 'maxFileSizeMb', min: 1, max: 10240},
        {key: 'retentionDays', min: 0, max: 36500},
        {key: 'maxTotalSizeMb', min: 0, max: 1048576},
        {key: 'queueSize', min: 100, max: 1000000}
    ]
};
const LIMITS = limitsByKey(SETTINGS.limits);

describe('toForm', () => {
    it('gives each number as a text and each list as one entry on each line', () => {
        const form = toForm(SETTINGS);

        expect(form).toEqual({
            enabled: true,
            logFailedLoginName: true,
            maxFileSizeMb: '50',
            retentionDays: '0',
            maxTotalSizeMb: '2048',
            queueSize: '10000',
            clientIpHeader: '',
            trustedProxies: '10.0.0.0/8\n::1',
            watchedRequests: 'PROVISIONING_API_CALL:POST:/modules/api/provisioning'
        });
    });

    it('gives an empty form for settings that are absent', () => {
        expect(toForm(undefined).trustedProxies).toBe('');
        expect(toForm({}).maxFileSizeMb).toBe('');
        expect(toForm(null).enabled).toBe(false);
    });
});

describe('splitList', () => {
    it('reads one entry on each line, and also entries that a comma separates', () => {
        expect(splitList(' 10.0.0.0/8 \n\n::1, 192.168.1.10 ,\n')).toEqual(['10.0.0.0/8', '::1', '192.168.1.10']);
    });

    it('gives no entry for an empty text', () => {
        expect(splitList('')).toEqual([]);
        expect(splitList(undefined)).toEqual([]);
    });
});

describe('limitsByKey', () => {
    it('gives the limits of a key', () => {
        expect(LIMITS.queueSize).toEqual({min: 100, max: 1000000});
        expect(limitsByKey(undefined)).toEqual({});
    });
});

describe('validate', () => {
    it('accepts the stored settings', () => {
        expect(validate(toForm(SETTINGS), LIMITS)).toEqual({});
    });

    it('refuses a number outside its limits, and gives the limits', () => {
        const form = {...toForm(SETTINGS), maxFileSizeMb: '0', queueSize: '1000001'};

        expect(validate(form, LIMITS)).toEqual({
            maxFileSizeMb: {message: 'error.number', values: {min: 1, max: 10240}},
            queueSize: {message: 'error.number', values: {min: 100, max: 1000000}}
        });
    });

    it('refuses a value that is not a whole number', () => {
        for (const value of ['', ' ', '1.5', '1e3', 'ten', '-', '+5', '0x10']) {
            const errors = validate({...toForm(SETTINGS), retentionDays: value}, LIMITS);
            expect(errors.retentionDays, `value "${value}"`).toEqual({message: 'error.number', values: {min: 0, max: 36500}});
        }
    });

    it('accepts a number with spaces around it', () => {
        expect(validate({...toForm(SETTINGS), retentionDays: ' 30 '}, LIMITS)).toEqual({});
    });

    it('refuses a header name with a character that a header name cannot hold', () => {
        expect(validate({...toForm(SETTINGS), clientIpHeader: 'X Forwarded'}, LIMITS))
            .toEqual({clientIpHeader: {message: 'error.clientIpHeader', values: {}}});
        expect(validate({...toForm(SETTINGS), clientIpHeader: 'a'.repeat(65)}, LIMITS).clientIpHeader).toBeDefined();
        expect(validate({...toForm(SETTINGS), clientIpHeader: ' X-Forwarded-For '}, LIMITS)).toEqual({});
    });

    it('refuses a total size below the size of one file, and accepts 0 as no limit', () => {
        const form = toForm(SETTINGS);

        expect(validate({...form, maxFileSizeMb: '50', maxTotalSizeMb: '49'}, LIMITS))
            .toEqual({maxTotalSizeMb: {message: 'error.maxTotalSizeMb', values: {min: 0, max: 1048576}}});
        expect(validate({...form, maxFileSizeMb: '50', maxTotalSizeMb: '50'}, LIMITS)).toEqual({});
        expect(validate({...form, maxFileSizeMb: '50', maxTotalSizeMb: '0'}, LIMITS)).toEqual({});
    });

    it('checks a number without limits against no limit', () => {
        expect(validate({...toForm(SETTINGS), queueSize: '5'}, {})).toEqual({});
    });
});

describe('toVariables', () => {
    const loaded = toForm(SETTINGS);

    it('gives only the values that differ from the loaded ones', () => {
        const form = {
            ...loaded,
            enabled: false,
            maxFileSizeMb: ' 20 ',
            clientIpHeader: ' X-Forwarded-For ',
            trustedProxies: '10.0.0.0/8\n\n192.168.0.0/16',
            watchedRequests: ''
        };

        expect(toVariables(loaded, form)).toEqual({
            enabled: false,
            maxFileSizeMb: 20,
            clientIpHeader: 'X-Forwarded-For',
            trustedProxies: ['10.0.0.0/8', '192.168.0.0/16'],
            watchedRequests: []
        });
    });

    it('gives nothing for a form that the user did not change', () => {
        expect(toVariables(loaded, loaded)).toEqual({});
    });

    it('gives also the keys whose stored value is not valid, so that the save corrects the file', () => {
        expect(toVariables(loaded, loaded, ['queueSize', 'fileName'])).toEqual({queueSize: 10000});
    });
});

describe('storedForm', () => {
    it('gives the texts that the form shows after the server stored its values', () => {
        const form = {...toForm(SETTINGS), maxFileSizeMb: ' 020 ', clientIpHeader: ' X-Real-IP ', trustedProxies: '::1, 10.0.0.1\n'};

        expect(storedForm(form)).toEqual({
            ...toForm(SETTINGS), maxFileSizeMb: '20', clientIpHeader: 'X-Real-IP', trustedProxies: '::1\n10.0.0.1'
        });
    });
});

describe('rebase', () => {
    it('takes the new values, and keeps the fields that the user changed since the old ones', () => {
        const sent = {a: '1', b: '2', c: '3'};
        const now = {a: '1', b: 'typed', c: '3'};
        const stored = {a: '1', b: '2', c: '03'};

        expect(rebase(sent, now, stored)).toEqual({a: '1', b: 'typed', c: '03'});
    });
});

describe('serverErrors', () => {
    it('names the entry of a list that the server refuses', () => {
        expect(serverErrors([{key: 'trustedProxies', item: 'proxy.local'}, {key: 'watchedRequests', item: null}]))
            .toEqual({
                trustedProxies: {message: 'error.trustedProxiesItem', values: {count: 1, items: 'proxy.local'}},
                watchedRequests: {message: 'error.watchedRequests', values: {}}
            });
    });

    it('names every entry of a list that the server refuses, in one message', () => {
        expect(serverErrors([
            {key: 'trustedProxies', item: 'proxy.local'},
            {key: 'trustedProxies', item: '10.0.0.0/99'},
            {key: 'trustedProxies', item: 'proxy.local'}
        ])).toEqual({
            trustedProxies: {message: 'error.trustedProxiesItem', values: {count: 2, items: 'proxy.local, 10.0.0.0/99'}}
        });
    });

    it('gives the message of the list when one of its errors names no entry', () => {
        expect(serverErrors([{key: 'watchedRequests', item: 'lower:GET:/x'}, {key: 'watchedRequests', item: null}]))
            .toEqual({watchedRequests: {message: 'error.watchedRequests', values: {}}});
    });

    it('gives the limits for a number that the server refuses', () => {
        expect(serverErrors([{key: 'queueSize', item: null}], LIMITS))
            .toEqual({queueSize: {message: 'error.number', values: {min: 100, max: 1000000}}});
    });

    it('ignores a key that the form does not hold', () => {
        expect(serverErrors([{key: 'fileName', item: null}], LIMITS)).toEqual({});
        expect(serverErrors(undefined)).toEqual({});
    });
});

describe('firstInvalidField', () => {
    it('gives the first field of the form that has an error', () => {
        expect(firstInvalidField({watchedRequests: {}, retentionDays: {}})).toBe('retentionDays');
        expect(firstInvalidField({})).toBeUndefined();
        expect(FIELD_ORDER).toContain('enabled');
    });
});

describe('isStopping', () => {
    it('is true only when the change turns the record off', () => {
        const loaded = toForm(SETTINGS);

        expect(isStopping(loaded, {...loaded, enabled: false})).toBe(true);
        expect(isStopping(loaded, loaded)).toBe(false);
        expect(isStopping({...loaded, enabled: false}, {...loaded, enabled: false})).toBe(false);
    });
});

describe('riskyChanges', () => {
    const loaded = toForm(SETTINGS);

    it('is empty for a change that stops nothing and deletes nothing', () => {
        expect(riskyChanges(loaded, loaded)).toEqual([]);
        expect(riskyChanges(loaded, {...loaded, queueSize: '5', maxTotalSizeMb: '4096'})).toEqual([]);
    });

    it('names a change that turns the record off', () => {
        expect(riskyChanges(loaded, {...loaded, enabled: false})).toEqual(['stop']);
    });

    it('names a change that lets the module delete files that it keeps today', () => {
        // The fixture keeps the files with no limit of age, and 2048 megabytes of them.
        expect(riskyChanges(loaded, {...loaded, retentionDays: '30'})).toEqual(['delete']);
        expect(riskyChanges(loaded, {...loaded, maxTotalSizeMb: '100'})).toEqual(['delete']);
        expect(riskyChanges({...loaded, retentionDays: '90'}, {...loaded, retentionDays: '30'})).toEqual(['delete']);
        expect(riskyChanges({...loaded, maxTotalSizeMb: '0'}, {...loaded, maxTotalSizeMb: '2048'})).toEqual(['delete']);
    });

    it('does not name a change that keeps more files', () => {
        expect(riskyChanges({...loaded, retentionDays: '30'}, {...loaded, retentionDays: '90'})).toEqual([]);
        expect(riskyChanges({...loaded, retentionDays: '30'}, {...loaded, retentionDays: '0'})).toEqual([]);
        expect(riskyChanges(loaded, {...loaded, maxTotalSizeMb: ' 0 '})).toEqual([]);
    });

    it('names both risks in the order of the question', () => {
        expect(riskyChanges(loaded, {...loaded, enabled: false, retentionDays: '1'})).toEqual(['stop', 'delete']);
    });
});

describe('permissionAccess', () => {
    it('says what the group and the other users can do with a file', () => {
        expect(permissionAccess('rw-------')).toBe('none');
        expect(permissionAccess('rw-r-----')).toBe('group');
        expect(permissionAccess('rw-r--r--')).toBe('all');
        expect(permissionAccess('rw----r--')).toBe('others');
    });

    it('says nothing for a text that it does not know', () => {
        expect(permissionAccess('rwxrwxrwx')).toBeNull();
        expect(permissionAccess(undefined)).toBeNull();
    });
});

describe('isDirty', () => {
    it('is true when one value differs from the loaded one', () => {
        const loaded = toForm(SETTINGS);

        expect(isDirty(loaded, {...loaded})).toBe(false);
        expect(isDirty(loaded, {...loaded, queueSize: '5'})).toBe(true);
    });
});
