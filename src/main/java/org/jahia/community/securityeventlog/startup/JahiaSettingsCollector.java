package org.jahia.community.securityeventlog.startup;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.settings.SettingsBean;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.UnaryOperator;

/**
 * Records the settings of Jahia that changed since the last start: the ones that Jahia read from
 * jahia.properties, from jahia.node.properties and from its other sources. The log names the settings,
 * and never a value: a setting can hold a password.
 * <p>
 * Jahia reads its settings when it starts, so one comparison at the start of the module is enough. The
 * new reference is saved only when the events are in the file of the log. When they are lost, the next
 * start finds the same changes again.
 */
@Component(service = {}, immediate = true)
public class JahiaSettingsCollector {

    static final String EVENT_CHANGED = "JAHIA_SETTINGS_CHANGED";
    static final String EVENT_REFERENCE_CREATED = "JAHIA_SETTINGS_REFERENCE_CREATED";
    static final String REASON_NO_REFERENCE = "no_reference";
    static final String REASON_UNREADABLE = "unreadable_reference";
    static final String REASON_NOT_SAVED = "reference_not_saved";

    private static final Logger LOGGER = LoggerFactory.getLogger(JahiaSettingsCollector.class);
    private static final String FOLDER = "security-event-log";
    private static final String NODE_PROPERTY = "cluster.node.serverId";

    private SecurityEventLog eventLog;
    private LossCounter losses;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    @Activate
    public void activate() {
        try {
            SettingsBean jahia = SettingsBean.getInstance();
            Path folder = Paths.get(jahia.getJahiaVarDiskPath(), FOLDER);
            compare(textsOf(jahia.getPropertiesFile(), jahia::getPropertyValue), new ReferenceFile(folder, System.getProperty(NODE_PROPERTY)));
        } catch (RuntimeException | LinkageError e) {
            // The other collectors must work even if this one cannot.
            losses.lose("the comparison of the settings of Jahia", e);
        }
    }

    /**
     * @param properties the settings of Jahia
     * @param reader     gives the value that Jahia uses, with the system properties that it names
     * @return a copy of the settings: Jahia can change the object
     */
    static Map<String, String> textsOf(Properties properties, UnaryOperator<String> reader) {
        Map<String, String> settings = new TreeMap<>();
        for (String name : properties.stringPropertyNames()) {
            String value = reader.apply(name);
            settings.put(name, value == null ? "" : value);
        }
        return settings;
    }

    void compare(Map<String, String> settings, ReferenceFile file) {
        if (!eventLog.settings().isEnabled()) {
            // The reference stays: the first start with the log on reports the changes since then.
            return;
        }
        SettingsReference old;
        try {
            Optional<SettingsReference> stored = file.read();
            if (!stored.isPresent()) {
                createReference(settings, file, REASON_NO_REFERENCE);
                return;
            }
            old = stored.get();
        } catch (IOException e) {
            LOGGER.warn("Cannot read {}: the changes of the settings of Jahia since the last start are not known",
                    file.getPath(), e);
            createReference(settings, file, REASON_UNREADABLE);
            return;
        }
        SettingsChanges changes = old.changesTo(settings);
        if (!changes.isEmpty()) {
            recordAll(eventsOf(changes), () -> save(settings, file));
        }
    }

    /** Records the events, and runs the action when all of them are in the file. */
    private void recordAll(List<SecurityEvent> events, Runnable whenAllWritten) {
        AtomicInteger missing = new AtomicInteger(events.size());
        for (SecurityEvent event : events) {
            eventLog.recordEvent(event, () -> {
                if (missing.decrementAndGet() == 0) {
                    whenAllWritten.run();
                }
            });
        }
    }

    /** One event, or more when the names are too many for one line. Each event gives the full numbers. */
    private static List<SecurityEvent> eventsOf(SettingsChanges changes) {
        List<SettingsChanges> parts = changes.parts();
        List<SecurityEvent> events = new ArrayList<>();
        for (SettingsChanges part : parts) {
            SecurityEvent.Builder event = event(EVENT_CHANGED)
                    .detail("addedCount", Integer.toString(changes.getAdded().size()))
                    .detail("changedCount", Integer.toString(changes.getChanged().size()))
                    .detail("removedCount", Integer.toString(changes.getRemoved().size()));
            if (parts.size() > 1) {
                event.detail("part", Integer.toString(events.size() + 1)).detail("parts", Integer.toString(parts.size()));
            }
            events.add(event.detailList("added", part.getAdded())
                    .detailList("changed", part.getChanged())
                    .detailList("removed", part.getRemoved())
                    .build());
        }
        return events;
    }

    private void createReference(Map<String, String> settings, ReferenceFile file, String reason) {
        SecurityEvent event = event(EVENT_REFERENCE_CREATED)
                .reason(reason)
                .detail("settingsCount", Integer.toString(settings.size()))
                .build();
        recordAll(Collections.singletonList(event), () -> save(settings, file));
    }

    private void save(Map<String, String> settings, ReferenceFile file) {
        try {
            file.write(SettingsReference.of(settings));
        } catch (IOException e) {
            LOGGER.error("Cannot write {}: the next start compares the settings of Jahia with an older start, or with "
                    + "none", file.getPath(), e);
            eventLog.recordEvent(event(EVENT_REFERENCE_CREATED).outcome(Outcome.FAILURE).reason(REASON_NOT_SAVED).build());
        }
    }

    private static SecurityEvent.Builder event(String eventType) {
        return SecurityEvent.builder(eventType, EventNames.CATEGORY_CONFIGURATION, EventNames.SOURCE_SETTINGS);
    }
}
