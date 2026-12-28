package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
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
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Records the events that other modules post on the topic
 * <code>org/jahia/community/security/audit/EVENT_TYPE</code>. This is how a module adds its own
 * events to the log, with no dependency on this module.
 * <p>
 * Any bundle can post on the topic, so each line says that its source is "eventadmin". A property is
 * written only when it is a text, a number or a boolean: an object is never turned into text. A
 * property whose name says that it may hold a secret is left out, and the line names it. An outcome
 * that the module does not know is recorded as "unknown", and never as a success.
 */
@Component(service = EventHandler.class, immediate = true,
        property = EventConstants.EVENT_TOPIC + "=" + EventNames.EXTERNAL_TOPIC_PREFIX + "*")
public class ExternalEventHandler implements EventHandler {

    private static final Logger LOGGER = LoggerFactory.getLogger(ExternalEventHandler.class);
    static final int MAX_DETAIL_FIELDS = 20;
    /** The most refused types that the module names in the log of Jahia: a type can be any text. */
    private static final int MAX_NAMED_REFUSALS = 100;
    private static final int MAX_NAMED_LENGTH = 100;
    static final String DETAIL_IGNORED = "ignoredProperties";
    static final String DETAIL_RECEIVED_AT = "receivedAt";
    static final String DETAIL_OUTCOME_RAW = "outcomeRaw";
    /** The longest text of an outcome that the module does not know and still writes. */
    static final int MAX_OUTCOME_LENGTH = 64;

    private static final String PROP_SESSION_REF = "sessionRef";
    private static final String PROP_TIMESTAMP = "timestamp";
    private static final String PROP_OUTCOME = "outcome";
    /** The detail fields that the module writes itself: a producer cannot give them. */
    private static final Set<String> OWN_DETAIL_FIELDS = Set.of(DETAIL_IGNORED, DETAIL_RECEIVED_AT, DETAIL_OUTCOME_RAW);
    /** The first and the last time that a line can hold with a year of four digits. */
    private static final Instant MIN_TIMESTAMP = Instant.EPOCH;
    private static final Instant MAX_TIMESTAMP = Instant.parse("9999-12-31T23:59:59.999999999Z");
    private static final Pattern SHA_256_HEX = Pattern.compile("[0-9a-f]{64}");

    private static final Set<String> RESERVED = Set.of("actor", "effectiveUser", "target", "site", "path", "sourceIp",
            PROP_OUTCOME, "reason", PROP_SESSION_REF, PROP_TIMESTAMP, "category");
    private static final String FRAMEWORK_PREFIX_EVENT = "event.";
    private static final String FRAMEWORK_PREFIX_SERVICE = "service.";
    private static final String FRAMEWORK_PREFIX_BUNDLE = "bundle.";

    private SecurityEventLog eventLog;
    private LossCounter losses;
    /** The refused types that the log of Jahia already names. */
    private final Set<String> namedRefusals = ConcurrentHashMap.newKeySet();

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    @Override
    public void handleEvent(Event event) {
        String topic = event.getTopic();
        if (!topic.startsWith(EventNames.EXTERNAL_TOPIC_PREFIX)) {
            return;
        }
        String eventType = topic.substring(EventNames.EXTERNAL_TOPIC_PREFIX.length());
        if (!Settings.isEventType(eventType) || eventType.startsWith(EventNames.LOG_TYPE_PREFIX)) {
            // Another bundle must not write the events that tell the state of the log itself.
            refuse(eventType);
            return;
        }
        try {
            List<String> ignored = new ArrayList<>();
            SecurityEvent.Builder builder = reservedFields(event, eventType, ignored);
            addDetail(event, builder, ignored);
            eventLog.recordEvent(builder.build());
        } catch (RuntimeException | LinkageError e) {
            // The event admin service catches an exception of a handler: the event must be counted here.
            losses.lose("an event of type " + eventType + " of another module", e);
        }
    }

    /** The module that posts gets no answer: the count and the log of Jahia tell that its event is not recorded. */
    private void refuse(String eventType) {
        losses.count();
        String name = FieldCleaner.cut(eventType, MAX_NAMED_LENGTH);
        if (namedRefusals.size() < MAX_NAMED_REFUSALS && namedRefusals.add(name)) {
            LOGGER.warn("The security event log refuses the event type {} of another module: a type has 3 to 64 "
                    + "characters, capital letters, digits and '_', and it does not start with {}. Each event of "
                    + "this type is counted as lost", name, EventNames.LOG_TYPE_PREFIX);
        }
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
        String givenTime = text(event, PROP_TIMESTAMP);
        Instant timestamp = timestampOf(givenTime);
        if (timestamp != null) {
            // The producer chose the time of the event: the line also gives the time of its arrival.
            builder.timestamp(timestamp).detail(DETAIL_RECEIVED_AT, EventJson.formatTimestamp(Instant.now()));
        } else if (givenTime != null && !(event.getProperty(PROP_TIMESTAMP) instanceof Number)) {
            // A number is not from the producer: the Event Admin service of Jahia adds the time in
            // milliseconds to each event that has none. For any other value, the line has the time of its
            // arrival, and says that it did not use the time of the producer.
            ignored.add(PROP_TIMESTAMP);
        }
        addOutcome(event, builder, ignored);
        return builder;
    }

    /**
     * An event with no outcome reports a success, as the contract of the topic says. An outcome that
     * names none of the known results is another case: the producer reports something, such as
     * "refused", and a line that says "success" would hide it. Such a line says "unknown", names the
     * property as ignored, and gives the text of the producer.
     */
    private static void addOutcome(Event event, SecurityEvent.Builder builder, List<String> ignored) {
        if (event.getProperty(PROP_OUTCOME) == null) {
            return;
        }
        String given = text(event, PROP_OUTCOME);
        Outcome outcome = Outcome.parse(given);
        if (outcome != null) {
            builder.outcome(outcome);
            return;
        }
        builder.outcome(Outcome.UNKNOWN);
        ignored.add(PROP_OUTCOME);
        if (given != null) {
            String kept = FieldCleaner.cut(given, MAX_OUTCOME_LENGTH);
            builder.detail(DETAIL_OUTCOME_RAW, kept);
            if (kept.length() != given.length()) {
                builder.truncated("detail." + DETAIL_OUTCOME_RAW);
            }
        }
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
            if (isDetail(name, value) && count < MAX_DETAIL_FIELDS) {
                builder.detail(name, value);
                count++;
            } else if (FieldCleaner.isValidKey(name)) {
                ignored.add(name);
            }
        }
        builder.detailList(DETAIL_IGNORED, ignored);
    }

    /** @return true when the module can write the property as a detail field of the line */
    private static boolean isDetail(String name, String value) {
        return value != null && FieldCleaner.isValidKey(name) && !FieldCleaner.isSecretKey(name)
                && !OWN_DETAIL_FIELDS.contains(name);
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

    /**
     * @return the time that the producer gave, or null when it gave none, one that is not valid, or one
     *         outside the years 1970 to 9999: such a time cannot be written as the others are
     */
    private static Instant timestampOf(String text) {
        if (text == null) {
            return null;
        }
        try {
            Instant instant = Instant.parse(text);
            return instant.isBefore(MIN_TIMESTAMP) || instant.isAfter(MAX_TIMESTAMP) ? null : instant;
        } catch (DateTimeParseException e) {
            return null;
        }
    }
}
