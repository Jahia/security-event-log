package org.jahia.community.securityeventlog.admin;

import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.config.WatchedRequest;
import org.jahia.community.securityeventlog.context.CidrRange;
import org.jahia.community.securityeventlog.json.FieldCleaner;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The values that an administrator asks to store. A value that is null keeps what is stored. The
 * update never holds the folder, the name or the permissions of the log file: these three keys
 * change only in the configuration file.
 */
public final class SettingsUpdate {

    /**
     * The limits of a list are the ones of a list in a line of the log. The event of a save gives the
     * old list and the new one, and a list that the line cuts could hide an entry.
     */
    public static final int MAX_ITEMS = FieldCleaner.MAX_LIST_ITEMS;
    /** The longest entry of a list. */
    public static final int MAX_ITEM_LENGTH = FieldCleaner.MAX_VALUE_LENGTH;
    /** The largest number of characters of the entries of a list together. */
    public static final int MAX_LIST_LENGTH = FieldCleaner.MAX_LIST_LENGTH;
    /** A trusted range shares at least these bits: a shorter prefix would trust nearly every address. */
    public static final int MIN_IPV4_PREFIX = 8;
    public static final int MIN_IPV6_PREFIX = 16;

    private static final String LIST_SEPARATOR = ",";
    private static final String STORED_SEPARATOR = ", ";
    private static final int IPV4_BITS = 32;
    /** The event types that start with this text are the ones of the log itself. */
    private static final String OWN_TYPE_PREFIX = "AUDIT_";
    /**
     * A rule that a web caller stores: a type, a method, a path and a condition, with letters, digits
     * and a few signs only. Felix replaces ${...} in a configuration file by a system property or an
     * environment variable, and a backslash starts an escape: a rule never holds these characters.
     */
    private static final Pattern RULE = Pattern.compile(
            "[A-Z][A-Z0-9_]*:(?:\\*|[A-Za-z]{1,16}):/[A-Za-z0-9._~/%-]*(?:\\?([A-Za-z0-9_.-]{1,64})=[A-Za-z0-9_.-]{1,64})?");

    /** The value of each key of the update, in the order of the configuration file: a text or a list of texts. */
    private final Map<String, Object> values;

    private SettingsUpdate(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    public static Builder builder() {
        return new Builder();
    }

    /** @return the keys that the update sets, in the order of the configuration file */
    Iterable<String> keys() {
        return values.keySet();
    }

    /** @return true when the value of the key is a list */
    boolean isList(String key) {
        return values.get(key) instanceof List;
    }

    /** @return the entries of a list key, trimmed and without the empty ones */
    @SuppressWarnings("unchecked")
    List<String> listOf(String key) {
        return (List<String>) values.get(key);
    }

    /** @return the text to store for the key */
    String storedText(String key) {
        return isList(key) ? String.join(STORED_SEPARATOR, listOf(key)) : (String) values.get(key);
    }

    /** @return one error for each key whose value the module refuses; empty when the update is valid */
    List<SettingsError> validate() {
        List<SettingsError> errors = new ArrayList<>();
        Map<String, String> texts = new LinkedHashMap<>();
        for (String key : values.keySet()) {
            texts.put(key, storedText(key));
        }
        java.util.Set<String> invalid = Settings.parse(texts).getInvalidKeys();
        for (String key : values.keySet()) {
            if (isList(key)) {
                validateList(key, errors);
            } else if (invalid.contains(key)) {
                errors.add(new SettingsError(key, null));
            }
        }
        return errors;
    }

    /** One error with no entry when the list is too long, or one error for each entry that is not valid. */
    private void validateList(String key, List<SettingsError> errors) {
        List<String> items = listOf(key);
        int length = 0;
        for (String item : items) {
            length += item.length();
        }
        if (items.size() > MAX_ITEMS || length > MAX_LIST_LENGTH) {
            errors.add(new SettingsError(key, null));
            return;
        }
        Predicate<String> accepts = Settings.KEY_TRUSTED_PROXIES.equals(key)
                ? SettingsUpdate::isTrustedRange
                : SettingsUpdate::isRule;
        for (String item : items) {
            if (item.length() > MAX_ITEM_LENGTH) {
                errors.add(new SettingsError(key, null));
            } else if (item.contains(LIST_SEPARATOR) || !accepts.test(item)) {
                errors.add(new SettingsError(key, item));
            }
        }
    }

    /** An address or a range, and not a range that holds nearly every address. */
    private static boolean isTrustedRange(String item) {
        CidrRange range = CidrRange.parse(item);
        if (range == null) {
            return false;
        }
        int shortest = range.getAddressBits() == IPV4_BITS ? MIN_IPV4_PREFIX : MIN_IPV6_PREFIX;
        return range.getPrefixLength() >= shortest;
    }

    /**
     * A rule that the module reads, written with the characters of {@link #RULE} only. The rule does
     * not take an event type of the log itself. Its condition does not name a secret, because the
     * value of the condition goes to the log when the rule changes.
     */
    private static boolean isRule(String item) {
        Matcher matcher = RULE.matcher(item);
        if (!matcher.matches() || WatchedRequest.parse(item) == null || item.startsWith(OWN_TYPE_PREFIX)) {
            return false;
        }
        String parameter = matcher.group(1);
        return parameter == null || !FieldCleaner.isSecretKey(parameter);
    }

    /** Builds an update. The keys keep the order of the configuration file, whatever the order of the calls. */
    public static final class Builder {

        private Boolean enabled;
        private Integer maxFileSizeMb;
        private Integer retentionDays;
        private Integer maxTotalSizeMb;
        private Integer queueSize;
        private String clientIpHeader;
        private List<String> trustedProxies;
        private List<String> watchedRequests;
        private Boolean logFailedLoginName;

        private Builder() {
        }

        public Builder enabled(Boolean value) {
            this.enabled = value;
            return this;
        }

        public Builder maxFileSizeMb(Integer value) {
            this.maxFileSizeMb = value;
            return this;
        }

        public Builder retentionDays(Integer value) {
            this.retentionDays = value;
            return this;
        }

        public Builder maxTotalSizeMb(Integer value) {
            this.maxTotalSizeMb = value;
            return this;
        }

        public Builder queueSize(Integer value) {
            this.queueSize = value;
            return this;
        }

        public Builder clientIpHeader(String value) {
            this.clientIpHeader = value;
            return this;
        }

        public Builder trustedProxies(List<String> value) {
            this.trustedProxies = value;
            return this;
        }

        public Builder watchedRequests(List<String> value) {
            this.watchedRequests = value;
            return this;
        }

        public Builder logFailedLoginName(Boolean value) {
            this.logFailedLoginName = value;
            return this;
        }

        public SettingsUpdate build() {
            Map<String, Object> values = new LinkedHashMap<>();
            put(values, Settings.KEY_ENABLED, enabled);
            put(values, Settings.KEY_MAX_FILE_SIZE_MB, maxFileSizeMb);
            put(values, Settings.KEY_RETENTION_DAYS, retentionDays);
            put(values, Settings.KEY_MAX_TOTAL_SIZE_MB, maxTotalSizeMb);
            put(values, Settings.KEY_QUEUE_SIZE, queueSize);
            put(values, Settings.KEY_CLIENT_IP_HEADER, clientIpHeader == null ? null : clientIpHeader.trim());
            putList(values, Settings.KEY_TRUSTED_PROXIES, trustedProxies);
            putList(values, Settings.KEY_WATCHED_REQUESTS, watchedRequests);
            put(values, Settings.KEY_LOG_FAILED_LOGIN_NAME, logFailedLoginName);
            return new SettingsUpdate(values);
        }

        private static void put(Map<String, Object> values, String key, Object value) {
            if (value != null) {
                values.put(key, value.toString());
            }
        }

        private static void putList(Map<String, Object> values, String key, List<String> items) {
            if (items == null) {
                return;
            }
            List<String> kept = new ArrayList<>();
            for (String item : items) {
                if (item != null && !item.trim().isEmpty()) {
                    kept.add(item.trim());
                }
            }
            values.put(key, Collections.unmodifiableList(kept));
        }
    }
}
