package org.jahia.community.securityeventlog.admin;

import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.config.WatchedRequest;
import org.jahia.community.securityeventlog.context.CidrRange;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * The values that an administrator asks to store. A value that is null keeps what is stored. The
 * update never holds the folder, the name or the permissions of the log file: these three keys
 * change only in the configuration file.
 */
public final class SettingsUpdate {

    /** The largest number of entries of a list. */
    public static final int MAX_ITEMS = 100;
    /** The longest entry of a list. */
    public static final int MAX_ITEM_LENGTH = 512;

    private static final String LIST_SEPARATOR = ",";
    private static final String STORED_SEPARATOR = ", ";
    private static final char FIRST_PRINTABLE = ' ';
    private static final char LAST_PRINTABLE = '~';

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

    private void validateList(String key, List<SettingsError> errors) {
        List<String> items = listOf(key);
        if (items.size() > MAX_ITEMS) {
            errors.add(new SettingsError(key, null));
            return;
        }
        Predicate<String> parses = Settings.KEY_TRUSTED_PROXIES.equals(key)
                ? item -> CidrRange.parse(item) != null
                : item -> WatchedRequest.parse(item) != null;
        for (String item : items) {
            if (item.length() > MAX_ITEM_LENGTH || !isPlain(item) || !parses.test(item)) {
                errors.add(new SettingsError(key, item.length() > MAX_ITEM_LENGTH ? null : item));
                return;
            }
        }
    }

    /** An entry holds printable ASCII only, and not the character that separates two entries. */
    private static boolean isPlain(String item) {
        if (item.contains(LIST_SEPARATOR)) {
            return false;
        }
        for (int i = 0; i < item.length(); i++) {
            char c = item.charAt(i);
            if (c < FIRST_PRINTABLE || c > LAST_PRINTABLE) {
                return false;
            }
        }
        return true;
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
