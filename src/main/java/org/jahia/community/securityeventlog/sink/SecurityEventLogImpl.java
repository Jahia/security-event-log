package org.jahia.community.securityeventlog.sink;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.context.EventEnricher;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.community.securityeventlog.json.EventJson;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Modified;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReadWriteLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import java.util.function.Function;

/**
 * The log of the module: it completes each event, writes it as one line of JSON and gives the line
 * to the writer thread. It reports its own start, stop and change of settings in the log.
 */
@Component(service = SecurityEventLog.class, immediate = true, configurationPid = Settings.PID)
public class SecurityEventLogImpl implements SecurityEventLog {

    static final String EVENT_STARTED = "AUDIT_LOG_STARTED";
    static final String EVENT_STOPPED = "AUDIT_LOG_STOPPED";
    static final String EVENT_SETTINGS_CHANGED = "AUDIT_LOG_SETTINGS_CHANGED";
    static final String EVENT_LOST = "AUDIT_EVENTS_LOST";
    static final String EVENT_FILES_DELETED = "AUDIT_LOG_FILES_DELETED";

    /** The most events about the log itself that wait while the configuration turns the log off. */
    static final int MAX_HELD_LINES = 16;

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityEventLogImpl.class);
    private static final long STOP_TIMEOUT_MILLIS = 5_000;
    private static final long BUILD_ERROR_LOG_INTERVAL_MILLIS = 60_000;
    private static final String DETAIL_COUNT = "count";
    private static final String NODE_PROPERTY = "cluster.node.serverId";
    private static final String LOG_DIR_PROPERTY = "jahia.log.dir";

    private final AtomicReference<State> state = new AtomicReference<>(State.stopped(Settings.parse(null)));
    /** Many threads record at the same time; the exchange of the writer runs alone. */
    private final ReadWriteLock lifecycle = new ReentrantReadWriteLock();
    /** One start, stop or change of settings at a time, with its wait for the old writer thread. */
    private final Object transition = new Object();
    private final AtomicLong nextBuildErrorLog = new AtomicLong();
    /** The events that a writer lost and that no file reports yet: the next writer reports them. */
    private final AtomicLong unreportedLoss = new AtomicLong();
    /**
     * The lines of the events about the log itself that came while the configuration turned the log
     * off, such as a save of the settings. The next writer writes them first, so the file says who
     * changed the settings, and who turned the log on again. The lock is the queue itself.
     */
    private final Deque<String> heldLines = new ArrayDeque<>();
    private final Clock clock;
    private final Function<Settings, LineSink> sinkFactory;
    private final long stopTimeoutMillis;

    /** The constructor that OSGi uses. */
    public SecurityEventLogImpl() {
        this(Clock.systemUTC(), null);
    }

    /** For the tests: a clock and a sink of their own. */
    SecurityEventLogImpl(Clock clock, Function<Settings, LineSink> sinkFactory) {
        this(clock, sinkFactory, STOP_TIMEOUT_MILLIS);
    }

    /** For the tests: also a time to stop of their own. */
    SecurityEventLogImpl(Clock clock, Function<Settings, LineSink> sinkFactory, long stopTimeoutMillis) {
        this.stopTimeoutMillis = stopTimeoutMillis;
        this.clock = clock;
        this.sinkFactory = sinkFactory == null ? this::fileSink : sinkFactory;
    }

    @Activate
    public void activate(Map<String, ?> properties) {
        replaceWriter(null, Settings.parse(properties), EVENT_STARTED);
    }

    @Modified
    public void modified(Map<String, ?> properties) {
        Settings next = Settings.parse(properties);
        synchronized (transition) {
            // The file that the log leaves must say why it has no later line.
            replaceWriter(leavesTheFile(state.get().settings, next) ? EVENT_SETTINGS_CHANGED : null, next, EVENT_SETTINGS_CHANGED);
        }
    }

    @Deactivate
    public void deactivate() {
        replaceWriter(EVENT_STOPPED, null, null);
        dropHeldLines();
    }

    /** The events that waited for the log to be on again have no file to go to: they are counted. */
    private void dropHeldLines() {
        int dropped;
        synchronized (heldLines) {
            dropped = heldLines.size();
            heldLines.clear();
        }
        if (dropped > 0) {
            unreportedLoss.addAndGet(dropped);
            LOGGER.error("{} security event(s) about the log itself waited for the log to be on again, and the module "
                    + "stops first: they are lost", dropped);
        }
    }

    /**
     * Stops the writer, and starts another one when there are new settings. A caller of
     * {@link #recordEvent(SecurityEvent)} waits only for the exchange of the two writers, so no event goes
     * to a writer that stopped. The wait for the old writer thread is outside that lock: a disk that
     * does not answer must not hold the threads that record. The new writer starts when the old one
     * is done, so two threads never write the same file; its lines wait in its queue until then. The
     * old writer stops also when the new one cannot be built. The new writer reports the events that
     * the old one lost and did not report, such as the lines that still waited when its time to stop
     * was over.
     *
     * @param lastEvent  the type of the last event of the old writer, or null for none
     * @param next       the new settings, or null to stop only
     * @param firstEvent the type of the first event of the new writer
     */
    private void replaceWriter(String lastEvent, Settings next, String firstEvent) {
        synchronized (transition) {
            AsyncLineWriter old = null;
            AsyncLineWriter fresh;
            lifecycle.writeLock().lock();
            try {
                old = detach(lastEvent);
                fresh = next == null ? null : attach(next, firstEvent);
            } finally {
                lifecycle.writeLock().unlock();
                // Also when the new writer cannot be built: the old thread and its file must not stay.
                if (old != null) {
                    unreportedLoss.addAndGet(old.stop(stopTimeoutMillis));
                }
            }
            if (fresh != null) {
                fresh.countLost(unreportedLoss.getAndSet(0));
                fresh.start();
            } else if (unreportedLoss.get() > 0) {
                LOGGER.error("{} security event(s) are lost and no file reports them: the next start of the log "
                        + "reports them, unless the module stops first", unreportedLoss.get());
            }
        }
    }

    /**
     * A caller waits only while a start, a stop or a change of settings exchanges the writer, so no
     * event goes to a writer that stopped, and none is dropped without a count.
     */
    @Override
    public void recordEvent(SecurityEvent event) {
        recordEvent(event, null);
    }

    @Override
    public void recordEvent(SecurityEvent event, Runnable whenWritten) {
        if (event == null) {
            return;
        }
        lifecycle.readLock().lock();
        try {
            State current = state.get();
            if (current.writer != null) {
                offer(current.writer, event, whenWritten);
            } else if (!current.settings.isEnabled() && isAboutTheLog(event)) {
                hold(event);
            }
        } finally {
            lifecycle.readLock().unlock();
        }
    }

    private static boolean isAboutTheLog(SecurityEvent event) {
        return EventNames.CATEGORY_AUDIT.equals(event.getCategory()) && EventNames.SOURCE_SELF.equals(event.getSource());
    }

    /**
     * Keeps the line of an event for the next writer. The line is built now, so it has the time, the
     * user and the address of this moment. When there is no room, the oldest line goes and is counted
     * as lost.
     */
    private void hold(SecurityEvent event) {
        String line;
        try {
            line = lineOf(event);
        } catch (RuntimeException e) {
            unreportedLoss.incrementAndGet();
            LOGGER.error("Cannot build the line of a security event of type {}: the event is counted as lost",
                    event.getEventType(), e);
            return;
        }
        boolean isFull;
        synchronized (heldLines) {
            isFull = heldLines.size() >= MAX_HELD_LINES;
            if (isFull) {
                // The newest events stay: the last one says who turned the log on again.
                heldLines.poll();
            }
            heldLines.add(line);
        }
        if (isFull) {
            unreportedLoss.incrementAndGet();
        }
    }

    /** Gives the writer the lines that waited for it. A line that the writer refuses is counted by it. */
    private void release(AsyncLineWriter writer) {
        synchronized (heldLines) {
            String line = heldLines.poll();
            while (line != null) {
                writer.offer(line);
                line = heldLines.poll();
            }
        }
    }

    private String lineOf(SecurityEvent event) {
        SecurityEvent complete = EventEnricher.enrich(event, RequestContext.current(), clock.instant());
        return EventJson.toLine(complete, UUID.randomUUID().toString(), nodeName());
    }

    @Override
    public void recordLoss() {
        lifecycle.readLock().lock();
        try {
            AsyncLineWriter writer = state.get().writer;
            if (writer != null) {
                writer.countLost();
            }
        } finally {
            lifecycle.readLock().unlock();
        }
    }

    /** A writer that stopped lost events after it gave its count: the writer of now reports them, or the next one. */
    private void addLateLoss(long count) {
        lifecycle.readLock().lock();
        try {
            AsyncLineWriter writer = state.get().writer;
            if (writer == null) {
                unreportedLoss.addAndGet(count);
            } else {
                writer.countLost(count);
            }
        } finally {
            lifecycle.readLock().unlock();
        }
    }

    /** An event whose line cannot be built is counted as lost: the failure never goes to the caller. */
    private void offer(AsyncLineWriter writer, SecurityEvent event, Runnable whenWritten) {
        try {
            String line = lineOf(event);
            if (whenWritten == null) {
                writer.offer(line);
            } else {
                writer.offer(line, whenWritten);
            }
        } catch (RuntimeException e) {
            writer.countLost();
            long now = clock.millis();
            long next = nextBuildErrorLog.get();
            if (now >= next && nextBuildErrorLog.compareAndSet(next, now + BUILD_ERROR_LOG_INTERVAL_MILLIS)) {
                LOGGER.error("Cannot build the line of a security event of type {}: the event is counted as lost",
                        event.getEventType(), e);
            }
        }
    }

    private static boolean leavesTheFile(Settings current, Settings next) {
        return !next.isEnabled() || !current.getDirectory().equals(next.getDirectory())
                || !current.getFileName().equals(next.getFileName());
    }

    @Override
    public Settings settings() {
        return state.get().settings;
    }

    /** @return the writer of the new settings, not started yet, or null when nothing is recorded */
    private AsyncLineWriter attach(Settings settings, String eventType) {
        for (String warning : settings.getWarnings()) {
            LOGGER.warn("Security event log configuration: {}", warning);
        }
        if (!settings.isEnabled()) {
            state.set(State.stopped(settings));
            LOGGER.warn("The security event log is disabled by its configuration: no event is recorded");
            return null;
        }
        LineSink sink = sinkFactory.apply(settings);
        if (sink == null) {
            state.set(State.stopped(settings));
            return null;
        }
        AsyncLineWriter writer = new AsyncLineWriter(sink, settings.getQueueSize(), this::lossLine, this::addLateLoss);
        state.set(new State(settings, writer));
        release(writer);
        // Names only: a value that is not valid stays out of the log.
        recordEvent(selfEvent(eventType).detailList(EventNames.DETAIL_INVALID_KEYS, settings.getInvalidKeys()).build());
        return writer;
    }

    /** @return the writer that the log leaves, which the caller must stop, or null when there was none */
    private AsyncLineWriter detach(String eventType) {
        State current = state.get();
        if (current.writer == null) {
            return null;
        }
        if (eventType != null) {
            recordEvent(selfEvent(eventType).build());
        }
        state.set(State.stopped(current.settings));
        return current.writer;
    }

    private LineSink fileSink(Settings settings) {
        String directory = settings.getDirectory().isEmpty() ? System.getProperty(LOG_DIR_PROPERTY, "") : settings.getDirectory();
        if (directory.isEmpty()) {
            LOGGER.error("The security event log has no folder: set 'directory' in the configuration {}. "
                    + "No event is recorded", Settings.PID);
            return null;
        }
        Path path = Paths.get(directory).toAbsolutePath().normalize();
        LOGGER.info("The security event log writes to {}", path.resolve(settings.getFileName()));
        FilePolicy policy = new FilePolicy(settings.getMaxFileSizeBytes(), settings.getRetentionDays(),
                settings.getMaxTotalSizeBytes(), settings.getFilePermissions());
        return new RollingFileSink(path, settings.getFileName(), policy, clock, this::deletionLine);
    }

    private String lossLine(long count) {
        return writerLine(selfEvent(EVENT_LOST).outcome(Outcome.FAILURE).detail(DETAIL_COUNT, Long.toString(count)));
    }

    private String deletionLine(DeletedFiles deleted) {
        return writerLine(selfEvent(EVENT_FILES_DELETED).outcome(Outcome.SUCCESS)
                .detail(DETAIL_COUNT, Integer.toString(deleted.count()))
                .detail("byAge", Integer.toString(deleted.getByAge()))
                .detail("bySize", Integer.toString(deleted.getBySize()))
                .detail("oldestDay", deleted.getOldestDay().toString())
                .detail("newestDay", deleted.getNewestDay().toString()));
    }

    /** @return the line of an event that the writer thread itself reports: it has no request and no user */
    private String writerLine(SecurityEvent.Builder event) {
        SecurityEvent complete = event.timestamp(clock.instant()).context(EventNames.CONTEXT_BACKGROUND).build();
        return EventJson.toLine(complete, UUID.randomUUID().toString(), nodeName());
    }

    private static SecurityEvent.Builder selfEvent(String eventType) {
        // No context here: a start or a stop that a request causes keeps the user and the address of it.
        return SecurityEvent.builder(eventType, EventNames.CATEGORY_AUDIT, EventNames.SOURCE_SELF);
    }

    private static String nodeName() {
        return System.getProperty(NODE_PROPERTY);
    }

    /** The settings and the writer that go together. A null writer means that nothing is recorded. */
    private static final class State {

        private final Settings settings;
        private final AsyncLineWriter writer;

        State(Settings settings, AsyncLineWriter writer) {
            this.settings = settings;
            this.writer = writer;
        }

        static State stopped(Settings settings) {
            return new State(settings, null);
        }
    }
}
