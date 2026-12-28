package org.jahia.community.securityeventlog;

import org.slf4j.Logger;

import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;
import java.util.regex.Pattern;

/**
 * Counts the events that a part of the module could not record, and says why in the log of Jahia. No
 * call fails: a failure of the log must never reach the request, the save or the login that it reports.
 * <p>
 * Each part makes its counter when it gets the log. The class is then loaded before it is needed: a
 * bundle that is being replaced can load no class that it did not use before.
 */
public final class LossCounter {

    /** A failure that lasts gives one warning in this time: the count tells the rest. */
    static final long WARNING_INTERVAL_MILLIS = 60_000;
    static final int MAX_TEXT_LENGTH = 512;
    /** The characters that can end a line in a file or on a screen. */
    private static final Pattern LINE_BREAKING = Pattern.compile("[\\p{Cc}\\p{Zl}\\p{Zp}]");

    private final SecurityEventLog eventLog;
    private final Logger logger;
    private final LongSupplier clock;
    private final AtomicLong nextWarning = new AtomicLong(Long.MIN_VALUE);

    /**
     * @param eventLog the log that counts the lost events
     * @param logger   the logger of the part that uses the counter
     */
    public LossCounter(SecurityEventLog eventLog, Logger logger) {
        this(eventLog, logger, System::currentTimeMillis);
    }

    /** For the tests: a clock of their own, in milliseconds. */
    LossCounter(SecurityEventLog eventLog, Logger logger, LongSupplier clock) {
        this.eventLog = eventLog;
        this.logger = logger;
        this.clock = clock;
    }

    /**
     * Counts one lost event and logs its cause, once in {@link #WARNING_INTERVAL_MILLIS}.
     *
     * @param what  what the module could not record, for example "a change of a bundle". It can hold
     *              the path of a request or of a node: the warning keeps it on one line
     * @param cause the failure, or null when the event itself is the reason
     */
    public void lose(String what, Throwable cause) {
        count();
        long now = clock.getAsLong();
        long next = nextWarning.get();
        if (now >= next && nextWarning.compareAndSet(next, now + WARNING_INTERVAL_MILLIS)) {
            logger.warn("Cannot record {} in the security event log: the event is counted as lost. The next warning "
                    + "comes in one minute or later", onOneLine(what), cause);
        }
    }

    private static String onOneLine(String text) {
        String kept = text.length() > MAX_TEXT_LENGTH ? text.substring(0, MAX_TEXT_LENGTH) : text;
        return LINE_BREAKING.matcher(kept).replaceAll("_");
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
