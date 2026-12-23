package org.jahia.community.securityeventlog.config;

import org.jahia.community.securityeventlog.context.CidrRange;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.function.UnaryOperator;
import java.util.regex.Pattern;

/**
 * The settings of the module, read from its OSGi configuration. A value that is not valid is
 * replaced by its default, and {@link #getWarnings()} names the key.
 */
public final class Settings {

    /** The PID of the OSGi configuration of the module. */
    public static final String PID = "org.jahia.community.securityeventlog";

    static final String KEY_ENABLED = "enabled";
    static final String KEY_DIRECTORY = "directory";
    static final String KEY_FILE_NAME = "fileName";
    static final String KEY_MAX_FILE_SIZE_MB = "maxFileSizeMb";
    static final String KEY_RETENTION_DAYS = "retentionDays";
    static final String KEY_MAX_TOTAL_SIZE_MB = "maxTotalSizeMb";
    static final String KEY_FILE_PERMISSIONS = "filePermissions";
    static final String KEY_QUEUE_SIZE = "queueSize";
    static final String KEY_CLIENT_IP_HEADER = "clientIpHeader";
    static final String KEY_TRUSTED_PROXIES = "trustedProxies";
    static final String KEY_WATCHED_REQUESTS = "watchedRequests";
    static final String KEY_LOG_FAILED_LOGIN_NAME = "logFailedLoginName";

    static final String DEFAULT_FILE_NAME = "security-events.log";
    static final int DEFAULT_MAX_FILE_SIZE_MB = 50;
    static final int DEFAULT_MAX_TOTAL_SIZE_MB = 2048;
    static final String DEFAULT_FILE_PERMISSIONS = "rw-------";
    static final int DEFAULT_QUEUE_SIZE = 10_000;
    static final String DEFAULT_WATCHED_REQUESTS = "PROVISIONING_API_CALL:POST:/modules/api/provisioning,"
            + "GROOVY_CONSOLE_EXECUTION:*:/modules/tools/groovyConsole.jsp?runScript=true";

    private static final String LIST_SEPARATOR = ",";
    private static final long BYTES_PER_MB = 1024L * 1024L;
    private static final int MAX_QUEUE_SIZE = 1_000_000;
    private static final int MAX_FILE_SIZE_MB = 10_240;
    private static final int MAX_RETENTION_DAYS = 36_500;
    private static final int MAX_TOTAL_SIZE_MB = 1_048_576;
    /** The user of Jahia reads and writes; the group and the others can only get the right to read. */
    private static final Pattern FILE_PERMISSIONS = Pattern.compile("rw-[r-]--[r-]--");
    private static final Pattern EVENT_TYPE = Pattern.compile("[A-Z][A-Z0-9_]{2,63}");
    private static final Pattern FILE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,99}");
    private static final Pattern HEADER_NAME = Pattern.compile("[A-Za-z0-9-]{1,64}");

    private final boolean enabled;
    private final String directory;
    private final String fileName;
    private final long maxFileSizeBytes;
    private final int retentionDays;
    private final long maxTotalSizeBytes;
    private final String filePermissions;
    private final int queueSize;
    private final String clientIpHeader;
    private final List<CidrRange> trustedProxies;
    private final List<WatchedRequest> watchedRequests;
    private final boolean logFailedLoginName;
    private final List<String> warnings;

    private Settings(Reader reader) {
        this.enabled = reader.bool(KEY_ENABLED, true);
        this.directory = reader.text(KEY_DIRECTORY, "");
        this.fileName = reader.matching(KEY_FILE_NAME, FILE_NAME, DEFAULT_FILE_NAME);
        this.maxFileSizeBytes = reader.number(KEY_MAX_FILE_SIZE_MB, DEFAULT_MAX_FILE_SIZE_MB, 1, MAX_FILE_SIZE_MB) * BYTES_PER_MB;
        this.retentionDays = reader.number(KEY_RETENTION_DAYS, 0, 0, MAX_RETENTION_DAYS);
        this.maxTotalSizeBytes = reader.number(KEY_MAX_TOTAL_SIZE_MB, DEFAULT_MAX_TOTAL_SIZE_MB, 0, MAX_TOTAL_SIZE_MB) * BYTES_PER_MB;
        this.filePermissions = reader.matching(KEY_FILE_PERMISSIONS, FILE_PERMISSIONS, DEFAULT_FILE_PERMISSIONS);
        this.queueSize = reader.number(KEY_QUEUE_SIZE, DEFAULT_QUEUE_SIZE, 1, MAX_QUEUE_SIZE);
        this.clientIpHeader = reader.matching(KEY_CLIENT_IP_HEADER, HEADER_NAME, "");
        this.trustedProxies = Collections.unmodifiableList(reader.ranges(KEY_TRUSTED_PROXIES));
        this.watchedRequests = Collections.unmodifiableList(reader.watched(KEY_WATCHED_REQUESTS));
        this.logFailedLoginName = reader.bool(KEY_LOG_FAILED_LOGIN_NAME, true);
        this.warnings = Collections.unmodifiableList(reader.warnings);
    }

    /**
     * @param properties the properties of the OSGi configuration, possibly null
     * @return the settings; a missing key takes its default
     */
    public static Settings parse(Map<String, ?> properties) {
        return new Settings(new Reader(properties == null ? Collections.emptyMap() : properties));
    }

    /** @return true when the text can be the name of an event: capital letters, digits and '_' */
    public static boolean isEventType(String text) {
        return text != null && EVENT_TYPE.matcher(text).matches();
    }

    public boolean isEnabled() {
        return enabled;
    }

    /** @return the folder of the log file, or the empty text for the log folder of Jahia */
    public String getDirectory() {
        return directory;
    }

    public String getFileName() {
        return fileName;
    }

    public long getMaxFileSizeBytes() {
        return maxFileSizeBytes;
    }

    /** @return the number of days that a rotated file is kept; 0 keeps every file */
    public int getRetentionDays() {
        return retentionDays;
    }

    /** @return the largest total size of the rotated files; 0 sets no limit */
    public long getMaxTotalSizeBytes() {
        return maxTotalSizeBytes;
    }

    /** @return the POSIX permissions of each log file, such as rw-r----- */
    public String getFilePermissions() {
        return filePermissions;
    }

    public int getQueueSize() {
        return queueSize;
    }

    /** @return the name of the header in which a trusted proxy gives the client address, or the empty text */
    public String getClientIpHeader() {
        return clientIpHeader;
    }

    public List<CidrRange> getTrustedProxies() {
        return trustedProxies;
    }

    public List<WatchedRequest> getWatchedRequests() {
        return watchedRequests;
    }

    /** @return true when a failed login records the user name that the client sent */
    public boolean isLogFailedLoginName() {
        return logFailedLoginName;
    }

    /** @return one text for each value that was not valid; it names the key, never the value */
    public List<String> getWarnings() {
        return warnings;
    }

    /**
     * @param method the method of a request
     * @param path   the path of the request inside the web application
     * @return the first rule for this method and this path, whatever its condition on a parameter, or null
     */
    public WatchedRequest findWatched(String method, String path) {
        return findWatched(method, path, name -> null, false);
    }

    /**
     * @param method     the method of a request
     * @param path       the path of the request inside the web application
     * @param parameters gives the first value of a parameter of the request, or null
     * @return the first rule that records this request, with its condition on a parameter, or null
     */
    public WatchedRequest findWatched(String method, String path, UnaryOperator<String> parameters) {
        return findWatched(method, path, parameters, true);
    }

    private WatchedRequest findWatched(String method, String path, UnaryOperator<String> parameters, boolean checkParameter) {
        for (WatchedRequest watched : watchedRequests) {
            if (watched.matches(method, path) && (!checkParameter || watched.matchesParameter(parameters))) {
                return watched;
            }
        }
        return null;
    }

    /** Reads the values of the configuration and gathers the warnings. */
    private static final class Reader {

        private final Map<String, ?> properties;
        private final List<String> warnings = new ArrayList<>();

        Reader(Map<String, ?> properties) {
            this.properties = properties;
        }

        String text(String key, String defaultValue) {
            Object value = properties.get(key);
            return value == null ? defaultValue : value.toString().trim();
        }

        boolean bool(String key, boolean defaultValue) {
            String value = text(key, "");
            if (value.isEmpty()) {
                return defaultValue;
            }
            if ("true".equalsIgnoreCase(value) || "false".equalsIgnoreCase(value)) {
                return Boolean.parseBoolean(value);
            }
            warnings.add(key + " is not true or false: the default applies");
            return defaultValue;
        }

        int number(String key, int defaultValue, int min, int max) {
            String value = text(key, "");
            if (value.isEmpty()) {
                return defaultValue;
            }
            try {
                int number = Integer.parseInt(value);
                if (number >= min && number <= max) {
                    return number;
                }
            } catch (NumberFormatException e) {
                // reported below
            }
            warnings.add(key + " is not a number from " + min + " to " + max + ": the default applies");
            return defaultValue;
        }

        String matching(String key, Pattern pattern, String defaultValue) {
            String value = text(key, "");
            if (value.isEmpty()) {
                return defaultValue;
            }
            if (pattern.matcher(value).matches()) {
                return value;
            }
            warnings.add(key + " is not valid: the default applies");
            return defaultValue;
        }

        List<CidrRange> ranges(String key) {
            List<CidrRange> ranges = new ArrayList<>();
            for (String item : items(text(key, ""))) {
                CidrRange range = CidrRange.parse(item);
                if (range == null) {
                    warnings.add(key + " holds an entry that is not an address range: the entry is ignored");
                } else {
                    ranges.add(range);
                }
            }
            return ranges;
        }

        List<WatchedRequest> watched(String key) {
            List<WatchedRequest> rules = new ArrayList<>();
            // A key that is absent takes the default rules; a key that is empty records no request.
            String value = properties.containsKey(key) ? text(key, "") : DEFAULT_WATCHED_REQUESTS;
            for (String item : items(value)) {
                WatchedRequest rule = WatchedRequest.parse(item);
                if (rule == null) {
                    warnings.add(key + " holds a rule that is not EVENT_TYPE:METHOD:/path: the rule is ignored");
                } else {
                    rules.add(rule);
                }
            }
            return rules;
        }

        private static List<String> items(String value) {
            List<String> items = new ArrayList<>();
            for (String item : value.split(LIST_SEPARATOR)) {
                if (!item.trim().isEmpty()) {
                    items.add(item.trim());
                }
            }
            return items;
        }
    }
}
