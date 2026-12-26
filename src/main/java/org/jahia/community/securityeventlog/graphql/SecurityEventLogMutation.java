package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.admin.AdminPermission;
import org.jahia.community.securityeventlog.admin.SettingsUpdate;
import org.jahia.modules.graphql.provider.dxm.security.GraphQLRequiresPermission;

import java.util.List;

/** The mutations of the module. */
@GraphQLName("SecurityEventLogMutation")
@GraphQLDescription("The mutations of the Security Event Log module")
public class SecurityEventLogMutation {

    @GraphQLField
    @GraphQLName("saveSettings")
    @GraphQLDescription("Stores the settings of the module. An argument that is absent keeps the stored value. "
            + "The folder, the name and the permissions of the log file change only in the configuration file.")
    @GraphQLRequiresPermission(AdminPermission.NAME)
    @SuppressWarnings("java:S107") // one argument for each setting: the names are part of the schema
    public GqlSaveResult saveSettings(
            @GraphQLName("enabled") @GraphQLDescription("false stops the record of every event") Boolean enabled,
            @GraphQLName("maxFileSizeMb") @GraphQLDescription("The size at which the file is rotated, in megabytes") Integer maxFileSizeMb,
            @GraphQLName("retentionDays") @GraphQLDescription("The number of days that a rotated file is kept; 0 sets no limit") Integer retentionDays,
            @GraphQLName("maxTotalSizeMb") @GraphQLDescription("The largest total size of the rotated files, in megabytes; 0 sets no limit") Integer maxTotalSizeMb,
            @GraphQLName("queueSize") @GraphQLDescription("The number of events that can wait for the disk") Integer queueSize,
            @GraphQLName("clientIpHeader") @GraphQLDescription("The header in which a reverse proxy gives the client address; empty for none") String clientIpHeader,
            @GraphQLName("trustedProxies") @GraphQLDescription("The addresses or CIDR ranges of the reverse proxies") List<String> trustedProxies,
            @GraphQLName("watchedRequests") @GraphQLDescription("The HTTP requests to record, as EVENT_TYPE:METHOD:/path rules; an empty list records none") List<String> watchedRequests,
            @GraphQLName("logFailedLoginName") @GraphQLDescription("false removes the user name from a failed login") Boolean logFailedLoginName) {
        SettingsUpdate update = SettingsUpdate.builder()
                .enabled(enabled)
                .maxFileSizeMb(maxFileSizeMb)
                .retentionDays(retentionDays)
                .maxTotalSizeMb(maxTotalSizeMb)
                .queueSize(queueSize)
                .clientIpHeader(clientIpHeader)
                .trustedProxies(trustedProxies)
                .watchedRequests(watchedRequests)
                .logFailedLoginName(logFailedLoginName)
                .build();
        return new GqlSaveResult(SettingsAccess.call(service -> service.save(update)));
    }
}
