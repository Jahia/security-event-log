package org.jahia.community.securityeventlog.json;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;

import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Writes an event as one line of JSON, with the fields always in the same order. The last field,
 * "truncated", names the fields that are cut, and is absent when none is.
 */
public final class EventJson {

    private static final String DETAIL_PREFIX = "detail.";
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
        Set<String> truncated = new LinkedHashSet<>(event.getTruncated());
        field(out, "timestamp", formatTimestamp(event.getTimestamp()), "", truncated);
        field(out, "schemaVersion", EventNames.SCHEMA_VERSION, "", truncated);
        field(out, "eventId", eventId, "", truncated);
        field(out, "eventType", event.getEventType(), "", truncated);
        field(out, "category", event.getCategory(), "", truncated);
        field(out, "outcome", event.getOutcome() == null ? null : event.getOutcome().text(), "", truncated);
        field(out, "actor", event.getActor(), "", truncated);
        field(out, "effectiveUser", event.getEffectiveUser(), "", truncated);
        field(out, "target", event.getTarget(), "", truncated);
        field(out, "site", event.getSite(), "", truncated);
        field(out, "path", event.getPath(), "", truncated);
        field(out, "sourceIp", event.getSourceIp(), "", truncated);
        field(out, "node", node, "", truncated);
        field(out, "source", event.getSource(), "", truncated);
        field(out, "context", event.getContext(), "", truncated);
        field(out, "reason", event.getReason(), "", truncated);
        field(out, "sessionRef", event.getSessionRef(), "", truncated);
        detail(out, event, truncated);
        if (!truncated.isEmpty()) {
            separator(out);
            out.append("\"truncated\":");
            array(out, truncated);
        }
        return out.append('}').toString();
    }

    /** @return the time in UTC with milliseconds, such as 2026-12-23T19:04:05.123Z */
    public static String formatTimestamp(Instant instant) {
        return TIMESTAMP.format(instant);
    }

    /**
     * @param prefix    "" for a field of the line, "detail." for a field of its detail
     * @param truncated gets the name of the field when its value is cut
     */
    private static void field(StringBuilder out, String name, String value, String prefix, Set<String> truncated) {
        if (value == null) {
            return;
        }
        String kept = FieldCleaner.cutForLine(value);
        if (kept.length() != value.length()) {
            truncated.add(prefix + name);
        }
        separator(out);
        JsonEncoder.appendString(out, name);
        out.append(':');
        JsonEncoder.appendString(out, kept);
    }

    /** Writes the detail: its text fields, then its lists, each group in the order of its addition. */
    private static void detail(StringBuilder out, SecurityEvent event, Set<String> truncated) {
        if (event.getDetail().isEmpty() && event.getDetailLists().isEmpty()) {
            return;
        }
        separator(out);
        out.append("\"detail\":{");
        for (Map.Entry<String, String> entry : event.getDetail().entrySet()) {
            field(out, entry.getKey(), entry.getValue(), DETAIL_PREFIX, truncated);
        }
        for (Map.Entry<String, List<String>> entry : event.getDetailLists().entrySet()) {
            list(out, entry.getKey(), entry.getValue(), truncated);
        }
        out.append('}');
    }

    /**
     * Writes a list as an array. The array keeps {@link FieldCleaner#MAX_LIST_ITEMS} items and
     * {@link FieldCleaner#MAX_LIST_LENGTH} characters at most, so a list can never make a line that a
     * collector refuses for its size.
     */
    private static void list(StringBuilder out, String name, List<String> items, Set<String> truncated) {
        separator(out);
        JsonEncoder.appendString(out, name);
        out.append(":[");
        int written = 0;
        int length = 0;
        boolean complete = true;
        for (String item : items) {
            String kept = FieldCleaner.cutForLine(item);
            int keptLength = FieldCleaner.lengthInLine(kept);
            if (written == FieldCleaner.MAX_LIST_ITEMS || length + keptLength > FieldCleaner.MAX_LIST_LENGTH) {
                complete = false;
                break;
            }
            complete &= kept.length() == item.length();
            if (written > 0) {
                out.append(',');
            }
            JsonEncoder.appendString(out, kept);
            written++;
            length += keptLength;
        }
        out.append(']');
        if (!complete) {
            truncated.add(DETAIL_PREFIX + name);
        }
    }

    private static void array(StringBuilder out, Set<String> items) {
        out.append('[');
        boolean first = true;
        for (String item : items) {
            if (!first) {
                out.append(',');
            }
            JsonEncoder.appendString(out, item);
            first = false;
        }
        out.append(']');
    }

    private static void separator(StringBuilder out) {
        char last = out.charAt(out.length() - 1);
        if (last != '{') {
            out.append(',');
        }
    }
}
