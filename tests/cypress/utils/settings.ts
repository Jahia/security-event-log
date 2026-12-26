import gql from 'graphql-tag';

/**
 * Access to the settings of the module from a spec, through its GraphQL API.
 *
 * A call uses the Apollo client of the moment: `cy.apolloClient()` makes it act as `root`, and
 * `cy.apolloClient(user)` as another user. `cy.login()` does not change it.
 */

export const PID = 'org.jahia.community.securityeventlog';
export const PERMISSION = 'securityEventLogAdmin';
export const ROLE = 'security-event-log-administrator';
export const SCREEN_URL = '/jahia/administration/securityEventLog';

export interface NumberLimit {
    key: string;
    min: number;
    max: number;
}

export interface StoredSettings {
    enabled: boolean;
    directory: string;
    fileName: string;
    filePermissions: string;
    logFile: string | null;
    maxFileSizeMb: number;
    retentionDays: number;
    maxTotalSizeMb: number;
    queueSize: number;
    clientIpHeader: string;
    trustedProxies: string[];
    watchedRequests: string[];
    logFailedLoginName: boolean;
    invalidKeys: string[];
    limits: NumberLimit[];
}

/** The values that a save can change. A key that a save does not give keeps its stored value. */
export type SettingsChange = Partial<
    Pick<
        StoredSettings,
        | 'enabled'
        | 'maxFileSizeMb'
        | 'retentionDays'
        | 'maxTotalSizeMb'
        | 'queueSize'
        | 'clientIpHeader'
        | 'trustedProxies'
        | 'watchedRequests'
        | 'logFailedLoginName'
    >
>;

export interface SaveAnswer {
    saved: boolean;
    changedKeys: string[];
    errors: {key: string; item: string | null}[];
}

/** The answer of a call, with the messages of the errors of GraphQL when the server refused it. */
export interface Answer<T> {
    value: T | null;
    errors: string[];
}

const GET_SETTINGS = gql`
    query {
        securityEventLog {
            settings {
                enabled
                directory
                fileName
                filePermissions
                logFile
                maxFileSizeMb
                retentionDays
                maxTotalSizeMb
                queueSize
                clientIpHeader
                trustedProxies
                watchedRequests
                logFailedLoginName
                invalidKeys
                limits {
                    key
                    min
                    max
                }
            }
        }
    }
`;

const SAVE_SETTINGS = gql`
    mutation (
        $enabled: Boolean
        $maxFileSizeMb: Int
        $retentionDays: Int
        $maxTotalSizeMb: Int
        $queueSize: Int
        $clientIpHeader: String
        $trustedProxies: [String]
        $watchedRequests: [String]
        $logFailedLoginName: Boolean
    ) {
        securityEventLog {
            saveSettings(
                enabled: $enabled
                maxFileSizeMb: $maxFileSizeMb
                retentionDays: $retentionDays
                maxTotalSizeMb: $maxTotalSizeMb
                queueSize: $queueSize
                clientIpHeader: $clientIpHeader
                trustedProxies: $trustedProxies
                watchedRequests: $watchedRequests
                logFailedLoginName: $logFailedLoginName
            ) {
                saved
                changedKeys
                errors {
                    key
                    item
                }
            }
        }
    }
`;

const NODE_EXISTS = gql`
    query ($path: String!) {
        jcr {
            nodeByPath(path: $path) {
                path
                primaryNodeType {
                    name
                }
            }
        }
    }
`;

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const messagesOf = (result: any): string[] =>
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    (result?.errors || result?.graphQLErrors || []).map((error: any) => String(error.message));

/** Reads the settings as the user of the Apollo client. */
export const readSettings = (): Cypress.Chainable<Answer<StoredSettings>> =>
    cy.apollo({query: GET_SETTINGS, errorPolicy: 'all'}).then(result => ({
        value: (result?.data?.securityEventLog?.settings as StoredSettings) || null,
        errors: messagesOf(result)
    }));

/** Saves a change of the settings as the user of the Apollo client. */
export const saveSettings = (change: SettingsChange): Cypress.Chainable<Answer<SaveAnswer>> =>
    cy.apollo({mutation: SAVE_SETTINGS, variables: change, errorPolicy: 'all'}).then(result => {
        const answer = result?.data?.securityEventLog?.saveSettings as SaveAnswer | undefined;
        return {
            // Apollo adds the name of the GraphQL type to each object: a spec compares the two fields only.
            value: answer ?
                {
                    saved: answer.saved,
                    changedKeys: [...answer.changedKeys],
                    errors: answer.errors.map(error => ({key: error.key, item: error.item}))
                } :
                null,
            errors: messagesOf(result)
        };
    });

/** Gives the settings their first values back, and fails when the server does not store them. */
export const restoreSettings = (original: SettingsChange): void => {
    saveSettings(original).then(answer => {
        expect(answer.errors, 'errors of the restore of the settings').to.deep.equal([]);
        expect(answer.value?.saved, 'the settings are restored').to.equal(true);
    });
};

/** The values of the settings that a save can change, to give them back after a spec. */
export const editableValues = (settings: StoredSettings): SettingsChange => ({
    enabled: settings.enabled,
    maxFileSizeMb: settings.maxFileSizeMb,
    retentionDays: settings.retentionDays,
    maxTotalSizeMb: settings.maxTotalSizeMb,
    queueSize: settings.queueSize,
    clientIpHeader: settings.clientIpHeader,
    trustedProxies: settings.trustedProxies,
    watchedRequests: settings.watchedRequests,
    logFailedLoginName: settings.logFailedLoginName
});

/** The type of the node at a path of the repository, or null when the user cannot read a node there. */
export const nodeTypeAt = (path: string): Cypress.Chainable<string | null> =>
    cy
        .apollo({query: NODE_EXISTS, variables: {path}, errorPolicy: 'all'})
        .then(result => (result?.data?.jcr?.nodeByPath?.primaryNodeType?.name as string) || null);

const NODES_BY_QUERY = gql`
    query ($query: String!) {
        jcr {
            nodesByQuery(query: $query, queryLanguage: SQL2) {
                nodes {
                    path
                }
            }
        }
    }
`;

/** The paths of the nodes that hold the permission of the module. Jahia stores it below the node of the module. */
export const permissionPaths = (): Cypress.Chainable<string[]> =>
    cy
        .apollo({
            query: NODES_BY_QUERY,
            variables: {query: `SELECT * FROM [jnt:permission] WHERE localname() = '${PERMISSION}'`},
            errorPolicy: 'all'
        })
        .then(result => ((result?.data?.jcr?.nodesByQuery?.nodes as {path: string}[]) || []).map(node => node.path));

/** The lines of the configuration file of the module in the folder karaf/etc of Jahia. */
export const readConfigurationFile = (): Cypress.Chainable<string[]> =>
    cy
        .executeGroovy('groovy/readConfigurationFile.groovy', {})
        .then((result: string) => (JSON.parse(result) as {lines: string[]}).lines);
