package org.jahia.community.securityeventlog;

import org.jahia.community.securityeventlog.config.Settings;

/** The log of the security events. The collectors of this module give it what they see. */
public interface SecurityEventLog {

    /**
     * Records an event. The call returns at once: another thread writes the line. The log adds the
     * time, the client address and the real user of the request when the event does not have them.
     *
     * @param event the event; a null event is ignored
     */
    void recordEvent(SecurityEvent event);

    /**
     * Counts one event that a collector saw and could not give to {@link #recordEvent(SecurityEvent)}.
     * The log reports the count in an AUDIT_EVENTS_LOST event, so no loss is silent. The call does
     * nothing when the log records nothing.
     */
    void recordLoss();

    /** @return the settings in force; never null */
    Settings settings();
}
