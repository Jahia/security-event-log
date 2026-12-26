import {describe, expect, it} from 'vitest';
import {
    FIELD_ORDER,
    firstInvalidField,
    isDirty,
    isStopping,
    limitsByKey,
    serverErrors,
    splitList,
    toForm,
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
        {key: 'queueSize', min: 1, max: 1000000}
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
        expect(LIMITS.queueSize).toEqual({min: 1, max: 1000000});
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
            queueSize: {message: 'error.number', values: {min: 1, max: 1000000}}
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

    it('checks a number without limits against no limit', () => {
        expect(validate({...toForm(SETTINGS), queueSize: '5'}, {})).toEqual({});
    });
});

describe('toVariables', () => {
    it('gives the variables of the mutation', () => {
        const form = {
            ...toForm(SETTINGS),
            enabled: false,
            maxFileSizeMb: ' 20 ',
            clientIpHeader: ' X-Forwarded-For ',
            trustedProxies: '10.0.0.0/8\n\n192.168.0.0/16',
            watchedRequests: ''
        };

        expect(toVariables(form)).toEqual({
            enabled: false,
            logFailedLoginName: true,
            maxFileSizeMb: 20,
            retentionDays: 0,
            maxTotalSizeMb: 2048,
            queueSize: 10000,
            clientIpHeader: 'X-Forwarded-For',
            trustedProxies: ['10.0.0.0/8', '192.168.0.0/16'],
            watchedRequests: []
        });
    });
});

describe('serverErrors', () => {
    it('names the entry of a list that the server refuses', () => {
        expect(serverErrors([{key: 'trustedProxies', item: 'proxy.local'}, {key: 'watchedRequests', item: null}]))
            .toEqual({
                trustedProxies: {message: 'error.trustedProxiesItem', values: {item: 'proxy.local'}},
                watchedRequests: {message: 'error.watchedRequests', values: {}}
            });
    });

    it('gives the limits for a number that the server refuses', () => {
        expect(serverErrors([{key: 'queueSize', item: null}], LIMITS))
            .toEqual({queueSize: {message: 'error.number', values: {min: 1, max: 1000000}}});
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

describe('isDirty', () => {
    it('is true when one value differs from the loaded one', () => {
        const loaded = toForm(SETTINGS);

        expect(isDirty(loaded, {...loaded})).toBe(false);
        expect(isDirty(loaded, {...loaded, queueSize: '5'})).toBe(true);
    });
});
