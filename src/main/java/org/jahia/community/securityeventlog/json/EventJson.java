package org.jahia.community.securityeventlog.json;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Map;

/** Writes an event as one line of JSON, with the fields always in the same order. */
public final class EventJson {

    private static final DateTimeFormatter TIMESTAMP =
            DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);

    private EventJson() {
        // static helpers only
    }

    /**
     * @param event   the event; its timestamp must be set
     * @param eventId the identifier of the line
     * @param node    the name of the cluster node that writes the line, possibly null
     * @return the line, without the end of line
     */
    public static String toLine(SecurityEvent event, String eventId, String node) {
        StringBuilder out = new StringBuilder(256).append('{');
        field(out, "timestamp", formatTimestamp(event.getTimestamp()));
        field(out, "schemaVersion", EventNames.SCHEMA_VERSION);
        field(out, "eventId", eventId);
        field(out, "eventType", event.getEventType());
        field(out, "category", event.getCategory());
        field(out, "outcome", event.getOutcome() == null ? null : event.getOutcome().text());
        field(out, "actor", event.getActor());
        field(out, "effectiveUser", event.getEffectiveUser());
        field(out, "target", event.getTarget());
        field(out, "site", event.getSite());
        field(out, "path", event.getPath());
        field(out, "sourceIp", event.getSourceIp());
        field(out, "node", node);
        field(out, "source", event.getSource());
        field(out, "context", event.getContext());
        field(out, "reason", event.getReason());
        field(out, "sessionRef", event.getSessionRef());
        detail(out, event.getDetail());
        return out.append('}').toString();
    }

    /** @return the time in UTC with milliseconds, such as 2026-12-23T19:04:05.123Z */
    public static String formatTimestamp(Instant instant) {
        return TIMESTAMP.format(instant);
    }

    private static void field(StringBuilder out, String name, String value) {
        if (value == null) {
            return;
        }
        separator(out);
        JsonEncoder.appendString(out, name);
        out.append(':');
        JsonEncoder.appendString(out, FieldCleaner.limit(value));
    }

    private static void detail(StringBuilder out, Map<String, String> detail) {
        if (detail.isEmpty()) {
            return;
        }
        separator(out);
        out.append("\"detail\":{");
        for (Map.Entry<String, String> entry : detail.entrySet()) {
            field(out, entry.getKey(), entry.getValue());
        }
        out.append('}');
    }

    private static void separator(StringBuilder out) {
        char last = out.charAt(out.length() - 1);
        if (last != '{') {
            out.append(',');
        }
    }
}
