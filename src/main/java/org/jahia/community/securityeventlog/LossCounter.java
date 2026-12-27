package org.jahia.community.securityeventlog;

import org.slf4j.Logger;

/**
 * Counts the events that a part of the module could not record, and says why in the log of Jahia. No
 * call fails: a failure of the log must never reach the request, the save or the login that it reports.
 * <p>
 * Each part makes its counter when it gets the log. The class is then loaded before it is needed: a
 * bundle that is being replaced can load no class that it did not use before.
 */
public final class LossCounter {

    private final SecurityEventLog eventLog;
    private final Logger logger;

    /**
     * @param eventLog the log that counts the lost events
     * @param logger   the logger of the part that uses the counter
     */
    public LossCounter(SecurityEventLog eventLog, Logger logger) {
        this.eventLog = eventLog;
        this.logger = logger;
    }

    /**
     * Counts one lost event and logs its cause.
     *
     * @param what  what the module could not record, for example "a change of a bundle"
     * @param cause the failure
     */
    public void lose(String what, Throwable cause) {
        count();
        logger.warn("Cannot record {} in the security event log: the event is counted as lost", what, cause);
    }

    /** Counts one lost event. */
    public void count() {
        try {
            eventLog.recordLoss();
        } catch (RuntimeException | LinkageError e) {
            logger.warn("Cannot count a lost event in the security event log", e);
        }
    }
}
