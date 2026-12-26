// The logic of the settings form, with no React: what the form shows, what it checks and what it sends.

export const NUMBER_KEYS = ['maxFileSizeMb', 'retentionDays', 'maxTotalSizeMb', 'queueSize'];
export const LIST_KEYS = ['trustedProxies', 'watchedRequests'];
/** The fields in the order of the screen: the first one with an error takes the focus. */
export const FIELD_ORDER = [
    'enabled',
    'logFailedLoginName',
    'maxFileSizeMb',
    'retentionDays',
    'maxTotalSizeMb',
    'queueSize',
    'clientIpHeader',
    'trustedProxies',
    'watchedRequests'
];

const WHOLE_NUMBER = /^\d{1,9}$/;
const HEADER_NAME = /^[A-Za-z0-9-]{0,64}$/;
const LIST_SEPARATOR = /[\n,]/;

const numberText = value => (value === null || value === undefined ? '' : String(value));

/**
 * @param settings the settings of the GraphQL API, possibly absent
 * @returns the values of the form: each number as a text, each list as one entry on each line
 */
export const toForm = settings => {
    const source = settings || {};
    return {
        enabled: Boolean(source.enabled),
        logFailedLoginName: Boolean(source.logFailedLoginName),
        maxFileSizeMb: numberText(source.maxFileSizeMb),
        retentionDays: numberText(source.retentionDays),
        maxTotalSizeMb: numberText(source.maxTotalSizeMb),
        queueSize: numberText(source.queueSize),
        clientIpHeader: source.clientIpHeader || '',
        trustedProxies: (source.trustedProxies || []).join('\n'),
        watchedRequests: (source.watchedRequests || []).join('\n')
    };
};

/** @returns the entries of a text: one on each line, or separated by commas; the empty ones are left out */
export const splitList = text => (text || '')
    .split(LIST_SEPARATOR)
    .map(item => item.trim())
    .filter(Boolean);

/** @returns the limits of each key that holds a number, as {key: {min, max}} */
export const limitsByKey = limits => {
    const byKey = {};
    (limits || []).forEach(limit => {
        byKey[limit.key] = {min: limit.min, max: limit.max};
    });
    return byKey;
};

const numberError = limit => ({message: 'error.number', values: limit ? {min: limit.min, max: limit.max} : {}});

const isNumberInLimits = (text, limit) => {
    const trimmed = text.trim();
    if (!WHOLE_NUMBER.test(trimmed)) {
        return false;
    }

    const value = Number(trimmed);
    return !limit || (value >= limit.min && value <= limit.max);
};

/**
 * Checks what the browser can check. The server checks every value again, and it alone checks the
 * entries of the lists.
 *
 * @returns the errors as {field: {message, values}}; empty when the form can be sent
 */
export const validate = (form, limits) => {
    const errors = {};
    NUMBER_KEYS.forEach(key => {
        if (!isNumberInLimits(form[key], limits[key])) {
            errors[key] = numberError(limits[key]);
        }
    });
    if (!HEADER_NAME.test(form.clientIpHeader.trim())) {
        errors.clientIpHeader = {message: 'error.clientIpHeader', values: {}};
    }

    return errors;
};

/** @returns the variables of the mutation that saves the form */
export const toVariables = form => ({
    enabled: form.enabled,
    logFailedLoginName: form.logFailedLoginName,
    maxFileSizeMb: Number(form.maxFileSizeMb.trim()),
    retentionDays: Number(form.retentionDays.trim()),
    maxTotalSizeMb: Number(form.maxTotalSizeMb.trim()),
    queueSize: Number(form.queueSize.trim()),
    clientIpHeader: form.clientIpHeader.trim(),
    trustedProxies: splitList(form.trustedProxies),
    watchedRequests: splitList(form.watchedRequests)
});

/**
 * @param errors the errors of the save result of the GraphQL API
 * @param limits the limits of the numbers, as limitsByKey gives them
 * @returns the errors as {field: {message, values}}
 */
export const serverErrors = (errors, limits = {}) => {
    const byField = {};
    (errors || []).forEach(error => {
        if (!FIELD_ORDER.includes(error.key)) {
            return;
        }

        if (NUMBER_KEYS.includes(error.key)) {
            byField[error.key] = numberError(limits[error.key]);
        } else if (error.item) {
            byField[error.key] = {message: `error.${error.key}Item`, values: {item: error.item}};
        } else {
            byField[error.key] = {message: `error.${error.key}`, values: {}};
        }
    });
    return byField;
};

/** @returns the first field of the screen that has an error, or undefined */
export const firstInvalidField = errors => FIELD_ORDER.find(field => errors[field] !== undefined);

/** @returns true when the form turns off a record that the stored settings turn on */
export const isStopping = (loaded, form) => loaded.enabled && !form.enabled;

/** @returns true when one value of the form differs from the loaded one */
export const isDirty = (loaded, form) => FIELD_ORDER.some(field => loaded[field] !== form[field]);
