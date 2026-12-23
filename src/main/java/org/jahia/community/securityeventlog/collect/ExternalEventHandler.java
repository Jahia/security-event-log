package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.json.EventJson;
import org.jahia.community.securityeventlog.json.FieldCleaner;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventConstants;
import org.osgi.service.event.EventHandler;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Records the events that other modules post on the topic
 * <code>org/jahia/community/security/audit/EVENT_TYPE</code>. This is how a module adds its own
 * events to the log, with no dependency on this module.
 * <p>
 * Any bundle can post on the topic, so each line says that its source is "eventadmin". A property is
 * written only when it is a text, a number or a boolean: an object is never turned into text. A
 * property whose name says that it may hold a secret is left out, and the line names it.
 */
@Component(service = EventHandler.class, immediate = true,
        property = EventConstants.EVENT_TOPIC + "=" + EventNames.EXTERNAL_TOPIC_PREFIX + "*")
public class ExternalEventHandler implements EventHandler {

    static final int MAX_DETAIL_FIELDS = 20;
    static final String DETAIL_IGNORED = "ignoredProperties";
    static final String DETAIL_RECEIVED_AT = "receivedAt";
    /** The prefix of the events of the log itself. */
    static final String OWN_TYPE_PREFIX = "AUDIT_";

    private static final String PROP_SESSION_REF = "sessionRef";
    private static final Pattern SHA_256_HEX = Pattern.compile("[0-9a-f]{64}");

    private static final Set<String> RESERVED = Set.of("actor", "effectiveUser", "target", "site", "path", "sourceIp",
            "outcome", "reason", "sessionRef", "timestamp", "category");
    private static final String FRAMEWORK_PREFIX_EVENT = "event.";
    private static final String FRAMEWORK_PREFIX_SERVICE = "service.";
    private static final String FRAMEWORK_PREFIX_BUNDLE = "bundle.";

    private SecurityEventLog eventLog;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Override
    public void handleEvent(Event event) {
        String topic = event.getTopic();
        if (!topic.startsWith(EventNames.EXTERNAL_TOPIC_PREFIX)) {
            return;
        }
        String eventType = topic.substring(EventNames.EXTERNAL_TOPIC_PREFIX.length());
        if (!Settings.isEventType(eventType) || eventType.startsWith(OWN_TYPE_PREFIX)) {
            // Another bundle must not write the events that tell the state of the log itself.
            return;
        }
        List<String> ignored = new ArrayList<>();
        SecurityEvent.Builder builder = reservedFields(event, eventType, ignored);
        addDetail(event, builder, ignored);
        eventLog.record(builder.build());
    }

    private static SecurityEvent.Builder reservedFields(Event event, String eventType, List<String> ignored) {
        String category = text(event, "category");
        SecurityEvent.Builder builder = SecurityEvent.builder(eventType,
                        category == null ? EventNames.CATEGORY_EXTERNAL : category, EventNames.SOURCE_EVENT_ADMIN)
                .actor(text(event, "actor"))
                .effectiveUser(text(event, "effectiveUser"))
                .target(text(event, "target"))
                .site(text(event, "site"))
                .path(withoutQuery(text(event, "path")))
                .sourceIp(text(event, "sourceIp"))
                .reason(text(event, "reason"));
        String sessionRef = text(event, PROP_SESSION_REF);
        if (sessionRef != null && SHA_256_HEX.matcher(sessionRef).matches()) {
            builder.sessionRef(sessionRef);
        } else if (sessionRef != null) {
            // A value that is not a hash can be the session identifier itself.
            ignored.add(PROP_SESSION_REF);
        }
        Instant timestamp = timestampOf(text(event, "timestamp"));
        if (timestamp != null) {
            // The producer chose the time of the event: the line also gives the time of its arrival.
            builder.timestamp(timestamp).detail(DETAIL_RECEIVED_AT, EventJson.formatTimestamp(Instant.now()));
        }
        Outcome outcome = Outcome.parse(text(event, "outcome"));
        if (outcome != null) {
            builder.outcome(outcome);
        }
        return builder;
    }

    /** @return the path without what follows the first '?', ';' or '#': a query can hold a secret */
    static String withoutQuery(String path) {
        if (path == null) {
            return null;
        }
        for (int i = 0; i < path.length(); i++) {
            char c = path.charAt(i);
            if (c == '?' || c == ';' || c == '#') {
                return path.substring(0, i);
            }
        }
        return path;
    }

    private static void addDetail(Event event, SecurityEvent.Builder builder, List<String> ignored) {
        int count = 0;
        for (String name : event.getPropertyNames()) {
            if (RESERVED.contains(name) || isFrameworkProperty(name)) {
                continue;
            }
            String value = text(event, name);
            if (value == null || !FieldCleaner.isValidKey(name) || FieldCleaner.isSecretKey(name) || count >= MAX_DETAIL_FIELDS) {
                if (FieldCleaner.isValidKey(name)) {
                    ignored.add(name);
                }
                continue;
            }
            builder.detail(name, value);
            count++;
        }
        if (!ignored.isEmpty()) {
            builder.detail(DETAIL_IGNORED, String.join(",", ignored));
        }
    }

    private static boolean isFrameworkProperty(String name) {
        return name.startsWith(FRAMEWORK_PREFIX_EVENT) || name.startsWith(FRAMEWORK_PREFIX_SERVICE)
                || name.startsWith(FRAMEWORK_PREFIX_BUNDLE);
    }

    /** @return the property as text when it is a text, a number or a boolean; else null */
    private static String text(Event event, String name) {
        Object value = event.getProperty(name);
        return value instanceof String || value instanceof Number || value instanceof Boolean ? value.toString() : null;
    }

    /** @return the time that the producer gave, or null when it gave none or one that is not valid */
    private static Instant timestampOf(String text) {
        if (text == null) {
            return null;
        }
        try {
            return Instant.parse(text);
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
