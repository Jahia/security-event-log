import {gql} from '@apollo/client';

export const GET_SETTINGS = gql`
    query SecurityEventLogSettings {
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

export const SAVE_SETTINGS = gql`
    mutation SaveSecurityEventLogSettings(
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
