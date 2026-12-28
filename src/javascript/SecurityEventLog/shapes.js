import PropTypes from 'prop-types';

/** The ref of a control, in one of the two forms that React gives. */
export const refShape = PropTypes.oneOfType([
    PropTypes.func,
    PropTypes.shape({current: PropTypes.instanceOf(Element)})
]);

/** The limits of one number of the settings. */
const limitShape = PropTypes.shape({
    min: PropTypes.number,
    max: PropTypes.number
});

/** The stored settings, as the GraphQL API gives them. The screen reads these parts. */
export const settingsShape = PropTypes.shape({
    logFile: PropTypes.string,
    filePermissions: PropTypes.string,
    invalidKeys: PropTypes.arrayOf(PropTypes.string).isRequired,
    limits: PropTypes.arrayOf(PropTypes.shape({
        key: PropTypes.string.isRequired,
        min: PropTypes.number,
        max: PropTypes.number
    }))
});

/** The values of the fields. A number is a text, because the user types it. */
export const formShape = PropTypes.shape({
    enabled: PropTypes.bool.isRequired,
    logFailedLoginName: PropTypes.bool.isRequired,
    maxFileSizeMb: PropTypes.string.isRequired,
    retentionDays: PropTypes.string.isRequired,
    maxTotalSizeMb: PropTypes.string.isRequired,
    queueSize: PropTypes.string.isRequired,
    clientIpHeader: PropTypes.string.isRequired,
    trustedProxies: PropTypes.string.isRequired,
    watchedRequests: PropTypes.string.isRequired
});

/** The limits of the numbers, by the key of the setting. */
export const limitsShape = PropTypes.objectOf(limitShape);

/** The errors of the form, by the name of the field. */
export const errorsShape = PropTypes.objectOf(PropTypes.shape({
    message: PropTypes.string.isRequired,
    values: PropTypes.objectOf(PropTypes.number)
}));
