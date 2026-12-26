import {GET_SETTINGS, SAVE_SETTINGS} from '../SecurityEventLog/settings.gql';

export const SETTINGS = {
    __typename: 'SecurityEventLogSettings',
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
    trustedProxies: [],
    watchedRequests: ['PROVISIONING_API_CALL:POST:/modules/api/provisioning'],
    logFailedLoginName: true,
    invalidKeys: [],
    limits: [
        {__typename: 'SecurityEventLogNumberLimit', key: 'maxFileSizeMb', min: 1, max: 10240},
        {__typename: 'SecurityEventLogNumberLimit', key: 'retentionDays', min: 0, max: 36500},
        {__typename: 'SecurityEventLogNumberLimit', key: 'maxTotalSizeMb', min: 0, max: 1048576},
        {__typename: 'SecurityEventLogNumberLimit', key: 'queueSize', min: 1, max: 1000000}
    ]
};

/** The variables that the form sends when it saves the settings of SETTINGS without a change. */
export const VARIABLES = {
    enabled: true,
    logFailedLoginName: true,
    maxFileSizeMb: 50,
    retentionDays: 0,
    maxTotalSizeMb: 2048,
    queueSize: 10000,
    clientIpHeader: '',
    trustedProxies: [],
    watchedRequests: ['PROVISIONING_API_CALL:POST:/modules/api/provisioning']
};

/** @returns a mock of the query that loads the settings */
export const loadMock = (settings = SETTINGS) => ({
    request: {query: GET_SETTINGS},
    result: {data: {securityEventLog: {__typename: 'SecurityEventLogQuery', settings}}}
});

/** @returns a mock of the mutation that saves the settings, and that counts its calls */
export const saveMock = (variables, answer) => {
    const mock = {
        request: {query: SAVE_SETTINGS, variables},
        calls: 0,
        result: () => {
            mock.calls++;
            return {
                data: {
                    securityEventLog: {
                        __typename: 'SecurityEventLogMutation',
                        saveSettings: {
                            __typename: 'SecurityEventLogSaveResult',
                            saved: true,
                            changedKeys: [],
                            errors: [],
                            ...answer
                        }
                    }
                }
            };
        }
    };
    return mock;
};

export const settingsError = (key, item = null) => ({__typename: 'SecurityEventLogSettingsError', key, item});
