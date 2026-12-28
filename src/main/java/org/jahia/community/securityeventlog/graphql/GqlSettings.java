package org.jahia.community.securityeventlog.graphql;

import graphql.annotations.annotationTypes.GraphQLDescription;
import graphql.annotations.annotationTypes.GraphQLField;
import graphql.annotations.annotationTypes.GraphQLName;
import org.jahia.community.securityeventlog.admin.StoredSettings;
import org.jahia.community.securityeventlog.config.Settings;

import java.util.ArrayList;
import java.util.List;

/** The stored settings of the module, as the GraphQL API gives them. */
@GraphQLName("SecurityEventLogSettings")
@GraphQLDescription("The stored settings of the Security Event Log module. A stored value that is not valid shows as its default.")
public class GqlSettings {

    private final Settings settings;
    private final String logFile;

    GqlSettings(StoredSettings stored) {
        this.settings = stored.getSettings();
        this.logFile = stored.getLogFile();
    }

    @GraphQLField
    @GraphQLName("enabled")
    @GraphQLDescription("false: the module records no event")
    public Boolean getEnabled() {
        return settings.isEnabled();
    }

    @GraphQLField
    @GraphQLName("directory")
    @GraphQLDescription("The folder of the log file; empty for the log folder of Jahia. Read only.")
    public String getDirectory() {
        return settings.getDirectory();
    }

    @GraphQLField
    @GraphQLName("fileName")
    @GraphQLDescription("The name of the active log file. Read only.")
    public String getFileName() {
        return settings.getFileName();
    }

    @GraphQLField
    @GraphQLName("filePermissions")
    @GraphQLDescription("The POSIX permissions of each log file. Read only.")
    public String getFilePermissions() {
        return settings.getFilePermissions();
    }

    @GraphQLField
    @GraphQLName("logFile")
    @GraphQLDescription("The path of the active log file on this node, or null when no folder is known")
    public String getLogFile() {
        return logFile;
    }

    @GraphQLField
    @GraphQLName("maxFileSizeMb")
    @GraphQLDescription("The size at which the file is rotated, in megabytes")
    public Integer getMaxFileSizeMb() {
        return settings.getMaxFileSizeMb();
    }

    @GraphQLField
    @GraphQLName("retentionDays")
    @GraphQLDescription("The number of days that a rotated file is kept; 0 sets no limit")
    public Integer getRetentionDays() {
        return settings.getRetentionDays();
    }

    @GraphQLField
    @GraphQLName("maxTotalSizeMb")
    @GraphQLDescription("The largest total size of the rotated files, in megabytes; 0 sets no limit")
    public Integer getMaxTotalSizeMb() {
        return settings.getMaxTotalSizeMb();
    }

    @GraphQLField
    @GraphQLName("queueSize")
    @GraphQLDescription("The number of events that can wait for the disk")
    public Integer getQueueSize() {
        return settings.getQueueSize();
    }

    @GraphQLField
    @GraphQLName("clientIpHeader")
    @GraphQLDescription("The header in which a reverse proxy gives the client address; empty for none")
    public String getClientIpHeader() {
        return settings.getClientIpHeader();
    }

    @GraphQLField
    @GraphQLName("trustedProxies")
    @GraphQLDescription("The addresses or CIDR ranges of the reverse proxies")
    public List<String> getTrustedProxies() {
        return settings.getTrustedProxyTexts();
    }

    @GraphQLField
    @GraphQLName("watchedRequests")
    @GraphQLDescription("The HTTP requests to record, as EVENT_TYPE:METHOD:/path rules")
    public List<String> getWatchedRequests() {
        return settings.getWatchedRequestTexts();
    }

    @GraphQLField
    @GraphQLName("logFailedLoginName")
    @GraphQLDescription("false: a failed login does not record the user name that the client sent")
    public Boolean getLogFailedLoginName() {
        return settings.isLogFailedLoginName();
    }

    @GraphQLField
    @GraphQLName("invalidKeys")
    @GraphQLDescription("The keys whose stored value is not valid: a default applies, or an entry of a list is ignored")
    public List<String> getInvalidKeys() {
        return new ArrayList<>(settings.getInvalidKeys());
    }

    @GraphQLField
    @GraphQLName("limits")
    @GraphQLDescription("The smallest and the largest value of each key that holds a number")
    public List<GqlNumberLimit> getLimits() {
        List<GqlNumberLimit> limits = new ArrayList<>();
        for (Settings.NumberLimit limit : Settings.limits()) {
            limits.add(new GqlNumberLimit(limit));
        }
        return limits;
    }
}
