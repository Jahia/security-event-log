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

    /** @return the settings in force; never null */
    Settings settings();
}
