package org.jahia.community.securityeventlog.admin;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.config.WatchedRequest;
import org.osgi.service.cm.Configuration;
import org.osgi.service.cm.ConfigurationAdmin;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Dictionary;
import java.util.Enumeration;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

/**
 * Reads and changes the stored settings of the module for an administrator. The service writes
 * through the configuration service of OSGi, so Jahia applies the change without a restart. It
 * records each change in the log before it writes it: the event is then in the file that the old
 * settings name, also when the change stops the log.
 */
@Component(service = SettingsService.class, immediate = true)
public class SettingsService {

    static final String EVENT_SAVED = "AUDIT_LOG_SETTINGS_SAVED";
    static final String DETAIL_CHANGED_KEYS = "changedKeys";
    static final String DETAIL_OLD = "old.";
    static final String DETAIL_NEW = "new.";
    /** The rules whose condition got another value: the line gives no value of a condition. */
    static final String DETAIL_CHANGED_CONDITIONS = "changedConditions";

    private static final Logger LOGGER = LoggerFactory.getLogger(SettingsService.class);
    private static final String LOG_DIR_PROPERTY = "jahia.log.dir";
    /** Any bundle may own the configuration: the module must not bind it to the bundle that first reads it. */
    private static final String ANY_LOCATION = "?";
    /** The tries of a save while something else changes the configuration. */
    private static final int MAX_ATTEMPTS = 3;

    private ConfigurationAdmin configurationAdmin;
    private SecurityEventLog eventLog;
    private LossCounter losses;
    private final BooleanSupplier permission;
    private final Supplier<String> defaultFolder;

    /** The constructor that OSGi uses. */
    public SettingsService() {
        this.permission = AdminPermission::currentUserHasIt;
        this.defaultFolder = () -> System.getProperty(LOG_DIR_PROPERTY, "");
    }

    /** For the tests: a permission and a log folder of their own. */
    SettingsService(ConfigurationAdmin configurationAdmin, SecurityEventLog eventLog, BooleanSupplier permission,
                    String defaultFolder) {
        this.configurationAdmin = configurationAdmin;
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
        this.permission = permission;
        this.defaultFolder = () -> defaultFolder;
    }

    @Reference
    public void setConfigurationAdmin(ConfigurationAdmin configurationAdmin) {
        this.configurationAdmin = configurationAdmin;
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    /**
     * @return the stored settings and the path of the log file
     * @throws SecurityException     when the current user does not have the permission
     * @throws IllegalStateException when the configuration service does not answer
     */
    public StoredSettings read() {
        requirePermission();
        try {
            Settings settings = Settings.parse(stored());
            return new StoredSettings(settings, logFileOf(settings));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read the configuration " + Settings.PID, e);
        }
    }

    /**
     * Stores the values of an update. The service refuses the whole update when one value is not
     * valid, and it writes nothing when no value changes. When the configuration changes during the
     * save, for example with its file, the service starts again from the new configuration.
     *
     * @param update the values to store
     * @return what the save did; never null
     * @throws SecurityException when the current user does not have the permission
     */
    public synchronized SaveResult save(SettingsUpdate update) {
        requirePermission();
        List<SettingsError> errors = update.validate();
        if (!errors.isEmpty()) {
            return SaveResult.refused(errors);
        }
        try {
            for (int attempt = 0; attempt < MAX_ATTEMPTS; attempt++) {
                SaveResult result = trySave(update);
                if (result != null) {
                    return result;
                }
            }
        } catch (IOException e) {
            LOGGER.error("Cannot read the configuration {}: the settings are not saved", Settings.PID, e);
            return SaveResult.failed();
        }
        LOGGER.error("The configuration {} changed during each of {} tries: the settings are not saved", Settings.PID, MAX_ATTEMPTS);
        return SaveResult.failed();
    }

    /**
     * Computes the new configuration from the stored one and writes it.
     *
     * @return what the save did, or null when the configuration changed in the meantime: a write would
     *         then undo that change
     * @throws IOException when the configuration cannot be read
     */
    private SaveResult trySave(SettingsUpdate update) throws IOException {
        Configuration configuration = configurationAdmin.getConfiguration(Settings.PID, ANY_LOCATION);
        long version = configuration.getChangeCount();
        Map<String, Object> before = toMap(configuration.getProperties());
        Map<String, Object> after = new LinkedHashMap<>(before);
        for (String key : update.keys()) {
            after.put(key, update.storedText(key));
        }
        Settings oldSettings = Settings.parse(before);
        Settings newSettings = Settings.parse(after);
        if (changesTheSizes(update) && deletesEachFile(newSettings)) {
            return SaveResult.refused(Collections.singletonList(new SettingsError(Settings.KEY_MAX_TOTAL_SIZE_MB, null)));
        }
        List<String> changedKeys = changedKeys(update, oldSettings, newSettings);
        if (changedKeys.isEmpty()) {
            return SaveResult.saved(changedKeys);
        }
        // The configuration service of OSGi takes a Dictionary, and Hashtable is the one that the JDK has.
        @SuppressWarnings("java:S1149")
        Dictionary<String, Object> toWrite = new Hashtable<>(before);
        for (String key : changedKeys) {
            toWrite.put(key, update.storedText(key));
        }
        if (configuration.getChangeCount() != version) {
            return null;
        }
        recordSave(changedKeys, oldSettings, newSettings, Outcome.SUCCESS);
        try {
            configuration.update(toWrite);
        } catch (IOException | RuntimeException e) {
            LOGGER.error("Cannot write the configuration {}: the settings are not saved", Settings.PID, e);
            recordSave(changedKeys, oldSettings, newSettings, Outcome.FAILURE);
            return SaveResult.failed();
        }
        return SaveResult.saved(changedKeys);
    }

    private static boolean changesTheSizes(SettingsUpdate update) {
        for (String key : update.keys()) {
            if (Settings.KEY_MAX_FILE_SIZE_MB.equals(key) || Settings.KEY_MAX_TOTAL_SIZE_MB.equals(key)) {
                return true;
            }
        }
        return false;
    }

    /**
     * A total size below the size of one file would make the module delete each file as soon as it
     * leaves it. The value 0 sets no limit of size.
     */
    private static boolean deletesEachFile(Settings settings) {
        return settings.getMaxTotalSizeMb() != 0 && settings.getMaxTotalSizeMb() < settings.getMaxFileSizeMb();
    }

    private void requirePermission() {
        if (!permission.getAsBoolean()) {
            throw new SecurityException("The permission " + AdminPermission.NAME + " is required");
        }
    }

    private Map<String, Object> stored() throws IOException {
        return toMap(configurationAdmin.getConfiguration(Settings.PID, ANY_LOCATION).getProperties());
    }

    private static Map<String, Object> toMap(Dictionary<String, Object> properties) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (properties != null) {
            for (Enumeration<String> keys = properties.keys(); keys.hasMoreElements(); ) {
                String key = keys.nextElement();
                map.put(key, properties.get(key));
            }
        }
        return map;
    }

    /** A key changed when its value in force changes, or when its stored text was not valid. */
    private static List<String> changedKeys(SettingsUpdate update, Settings oldSettings, Settings newSettings) {
        List<String> changed = new ArrayList<>();
        for (String key : update.keys()) {
            if (oldSettings.getInvalidKeys().contains(key) || !valueOf(oldSettings, key).equals(valueOf(newSettings, key))) {
                changed.add(key);
            }
        }
        return changed;
    }

    /** @return the value in force of a key that an update can set: a list of texts, with one text for a single value */
    private static List<String> valueOf(Settings settings, String key) {
        switch (key) {
            case Settings.KEY_ENABLED:
                return one(settings.isEnabled());
            case Settings.KEY_MAX_FILE_SIZE_MB:
                return one(settings.getMaxFileSizeMb());
            case Settings.KEY_RETENTION_DAYS:
                return one(settings.getRetentionDays());
            case Settings.KEY_MAX_TOTAL_SIZE_MB:
                return one(settings.getMaxTotalSizeMb());
            case Settings.KEY_QUEUE_SIZE:
                return one(settings.getQueueSize());
            case Settings.KEY_CLIENT_IP_HEADER:
                return one(settings.getClientIpHeader());
            case Settings.KEY_TRUSTED_PROXIES:
                return settings.getTrustedProxyTexts();
            case Settings.KEY_WATCHED_REQUESTS:
                return settings.getWatchedRequestTexts();
            case Settings.KEY_LOG_FAILED_LOGIN_NAME:
                return one(settings.isLogFailedLoginName());
            default:
                throw new IllegalArgumentException("Not a key of an update: " + key);
        }
    }

    private static List<String> one(Object value) {
        return Collections.singletonList(String.valueOf(value));
    }

    /** A failure of the log never fails the save: the event is then counted as lost. */
    private void recordSave(List<String> changedKeys, Settings oldSettings, Settings newSettings, Outcome outcome) {
        try {
            SecurityEvent.Builder event = SecurityEvent.builder(EVENT_SAVED, EventNames.CATEGORY_AUDIT, EventNames.SOURCE_SELF)
                    .outcome(outcome)
                    .target(Settings.PID)
                    .detailList(DETAIL_CHANGED_KEYS, changedKeys);
            for (String key : changedKeys) {
                addValue(event, DETAIL_OLD + key, key, oldSettings);
                addValue(event, DETAIL_NEW + key, key, newSettings);
            }
            // The old value of such a key is the one that the module used, and not the one that was stored.
            event.detailList(EventNames.DETAIL_INVALID_KEYS, oldSettings.getInvalidKeys());
            if (changedKeys.contains(Settings.KEY_WATCHED_REQUESTS)) {
                event.detailList(DETAIL_CHANGED_CONDITIONS, changedConditions(oldSettings, newSettings));
            }
            eventLog.recordEvent(event.build());
        } catch (RuntimeException | LinkageError e) {
            losses.lose("a change of the settings", e);
        }
    }

    /** A list that is empty is written too: the line then shows that a save emptied it. */
    private static void addValue(SecurityEvent.Builder event, String field, String key, Settings settings) {
        if (Settings.KEY_WATCHED_REQUESTS.equals(key)) {
            event.detailListOrEmpty(field, rulesWithoutValues(settings));
        } else if (Settings.KEY_TRUSTED_PROXIES.equals(key)) {
            event.detailListOrEmpty(field, valueOf(settings, key));
        } else {
            event.detail(field, valueOf(settings, key).get(0));
        }
    }

    /** The value of a condition comes from a request, and the log never holds a value of a request. */
    private static List<String> rulesWithoutValues(Settings settings) {
        List<String> rules = new ArrayList<>();
        for (WatchedRequest rule : settings.getWatchedRequests()) {
            rules.add(rule.withoutValue());
        }
        return rules;
    }

    /** @return the rules, without the values of their conditions, whose values are not the same before and after */
    private static List<String> changedConditions(Settings oldSettings, Settings newSettings) {
        Map<String, Set<String>> oldRules = conditionsOfEachRule(oldSettings);
        List<String> changed = new ArrayList<>();
        conditionsOfEachRule(newSettings).forEach((rule, conditions) -> {
            if (oldRules.containsKey(rule) && !oldRules.get(rule).equals(conditions)) {
                changed.add(rule);
            }
        });
        return changed;
    }

    /** Two rules can differ by the value of their condition only: they have the same key here. */
    private static Map<String, Set<String>> conditionsOfEachRule(Settings settings) {
        Map<String, Set<String>> rules = new LinkedHashMap<>();
        for (WatchedRequest rule : settings.getWatchedRequests()) {
            rules.computeIfAbsent(rule.withoutValue(), key -> new HashSet<>()).add(rule.toString());
        }
        return rules;
    }

    private String logFileOf(Settings settings) {
        String folder = settings.getDirectory().isEmpty() ? defaultFolder.get() : settings.getDirectory();
        if (folder == null || folder.isEmpty()) {
            return null;
        }
        try {
            return Paths.get(folder).toAbsolutePath().normalize().resolve(settings.getFileName()).toString();
        } catch (InvalidPathException e) {
            return null;
        }
    }
}
