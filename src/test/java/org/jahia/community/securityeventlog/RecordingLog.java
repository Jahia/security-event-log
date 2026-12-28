package org.jahia.community.securityeventlog;

import org.jahia.community.securityeventlog.config.Settings;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** A log for the tests: it keeps the events that the collectors record. */
public final class RecordingLog implements SecurityEventLog {

    private final List<SecurityEvent> events = new ArrayList<>();
    private Settings settings = Settings.parse(null);
    private int losses;
    private boolean writes = true;

    @Override
    public void recordEvent(SecurityEvent event) {
        events.add(event);
    }

    @Override
    public void recordEvent(SecurityEvent event, Runnable whenWritten) {
        recordEvent(event);
        if (writes) {
            whenWritten.run();
        }
    }

    /** From now on, the log takes the events and never writes them, as on a full disk. */
    public void stopWriting() {
        writes = false;
    }

    @Override
    public void recordLoss() {
        losses++;
    }

    /** @return the number of events that the collectors reported as lost */
    public int losses() {
        return losses;
    }

    @Override
    public Settings settings() {
        return settings;
    }

    public void configure(Map<String, ?> properties) {
        settings = Settings.parse(properties);
    }

    public List<SecurityEvent> events() {
        return events;
    }

    /** @return the only event of the log */
    public SecurityEvent single() {
        if (events.size() != 1) {
            throw new AssertionError("Expected one event, got " + events.size());
        }
        return events.get(0);
    }
}
