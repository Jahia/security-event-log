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
    const itemsByField = {};
    (errors || []).filter(error => FIELD_ORDER.includes(error.key)).forEach(error => {
        if (NUMBER_KEYS.includes(error.key)) {
            byField[error.key] = numberError(limits[error.key]);
        } else if (error.item && !byField[error.key]) {
            itemsByField[error.key] = [...(itemsByField[error.key] || []), error.item];
        } else {
            // An error with no entry is about the whole list: its message replaces the entries.
            byField[error.key] = {message: `error.${error.key}`, values: {}};
        }
    });
    Object.keys(itemsByField).filter(key => !byField[key]).forEach(key => {
        // One message names every entry, so the user corrects the list in one pass.
        const items = [...new Set(itemsByField[key])];
        byField[key] = {message: `error.${key}Item`, values: {count: items.length, items: items.join(', ')}};
    });
    return byField;
};

/** @returns the first field of the screen that has an error, or undefined */
export const firstInvalidField = errors => FIELD_ORDER.find(field => errors[field] !== undefined);

/** @returns true when the form turns off a record that the stored settings turn on */
export const isStopping = (loaded, form) => loaded.enabled && !form.enabled;

const wholeNumber = text => Number(String(text).trim());

/** A limit of 0 keeps every file. A new limit deletes files when it is lower than the old one. */
const keepsLessFiles = (oldText, newText) => {
    const oldLimit = wholeNumber(oldText);
    const newLimit = wholeNumber(newText);
    return newLimit !== 0 && (oldLimit === 0 || newLimit < oldLimit);
};

/** @returns true when the form lets the module delete log files that the stored settings keep */
export const isDeleting = (loaded, form) => keepsLessFiles(loaded.retentionDays, form.retentionDays) ||
    keepsLessFiles(loaded.maxTotalSizeMb, form.maxTotalSizeMb);

/**
 * @returns the reasons to ask the user before a save of a valid form: 'stop' when the save turns the
 * record off, 'delete' when it lets the module delete files; empty when the save needs no question
 */
export const riskyChanges = (loaded, form) => [
    ...(isStopping(loaded, form) ? ['stop'] : []),
    ...(isDeleting(loaded, form) ? ['delete'] : [])
];

const PERMISSIONS = /^rw-([r-])--([r-])--$/;

/**
 * @param permissions the POSIX permissions of the log files, such as rw-r-----
 * @returns who can read the files beside the user of Jahia: 'none', 'group', 'others' or 'all';
 * null for a text that the module does not accept
 */
export const permissionAccess = permissions => {
    const match = PERMISSIONS.exec(permissions || '');
    if (!match) {
        return null;
    }

    const [, group, others] = match;
    if (group === 'r') {
        return others === 'r' ? 'all' : 'group';
    }

    return others === 'r' ? 'others' : 'none';
};

/** @returns true when one value of the form differs from the loaded one */
export const isDirty = (loaded, form) => FIELD_ORDER.some(field => loaded[field] !== form[field]);
