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
import java.util.Map;
import java.util.UUID;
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

    private static final Logger LOGGER = LoggerFactory.getLogger(SecurityEventLogImpl.class);
    private static final long STOP_TIMEOUT_MILLIS = 5_000;
    private static final String NODE_PROPERTY = "cluster.node.serverId";
    private static final String LOG_DIR_PROPERTY = "jahia.log.dir";

    private final AtomicReference<State> state = new AtomicReference<>(State.stopped(Settings.parse(null)));
    /** Many threads record at the same time; a start, a stop or a change of settings runs alone. */
    private final ReadWriteLock lifecycle = new ReentrantReadWriteLock();
    private final Clock clock;
    private final Function<Settings, LineSink> sinkFactory;

    /** The constructor that OSGi uses. */
    public SecurityEventLogImpl() {
        this(Clock.systemUTC(), null);
    }

    /** For the tests: a clock and a sink of their own. */
    SecurityEventLogImpl(Clock clock, Function<Settings, LineSink> sinkFactory) {
        this.clock = clock;
        this.sinkFactory = sinkFactory == null ? this::fileSink : sinkFactory;
    }

    @Activate
    public void activate(Map<String, ?> properties) {
        lifecycle.writeLock().lock();
        try {
            start(Settings.parse(properties), EVENT_STARTED);
        } finally {
            lifecycle.writeLock().unlock();
        }
    }

    @Modified
    public void modified(Map<String, ?> properties) {
        Settings next = Settings.parse(properties);
        lifecycle.writeLock().lock();
        try {
            // The file that the log leaves must say why it has no later line.
            stop(leavesTheFile(state.get().settings, next) ? EVENT_SETTINGS_CHANGED : null);
            start(next, EVENT_SETTINGS_CHANGED);
        } finally {
            lifecycle.writeLock().unlock();
        }
    }

    @Deactivate
    public void deactivate() {
        lifecycle.writeLock().lock();
        try {
            stop(EVENT_STOPPED);
        } finally {
            lifecycle.writeLock().unlock();
        }
    }

    /**
     * A change of settings stops one writer and starts another. A caller of this method waits for the
     * end of that change, so no event goes to a writer that stopped, and none is dropped without a count.
     */
    @Override
    public void record(SecurityEvent event) {
        if (event == null) {
            return;
        }
        lifecycle.readLock().lock();
        try {
            State current = state.get();
            if (current.writer != null) {
                SecurityEvent complete = EventEnricher.enrich(event, RequestContext.current(), clock.instant());
                current.writer.offer(EventJson.toLine(complete, UUID.randomUUID().toString(), nodeName()));
            }
        } finally {
            lifecycle.readLock().unlock();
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

    private void start(Settings settings, String eventType) {
        for (String warning : settings.getWarnings()) {
            LOGGER.warn("Security event log configuration: {}", warning);
        }
        if (!settings.isEnabled()) {
            state.set(State.stopped(settings));
            LOGGER.warn("The security event log is disabled by its configuration: no event is recorded");
            return;
        }
        LineSink sink = sinkFactory.apply(settings);
        if (sink == null) {
            state.set(State.stopped(settings));
            return;
        }
        AsyncLineWriter writer = new AsyncLineWriter(sink, settings.getQueueSize(), this::lossLine);
        writer.start();
        state.set(new State(settings, writer));
        record(selfEvent(eventType).build());
    }

    private void stop(String eventType) {
        State current = state.get();
        if (current.writer == null) {
            return;
        }
        if (eventType != null) {
            record(selfEvent(eventType).build());
        }
        state.set(State.stopped(current.settings));
        current.writer.stop(STOP_TIMEOUT_MILLIS);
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
        return new RollingFileSink(path, settings.getFileName(), policy, clock);
    }

    private String lossLine(long count) {
        SecurityEvent event = selfEvent(EVENT_LOST).outcome(Outcome.FAILURE)
                .timestamp(clock.instant())
                .context(EventNames.CONTEXT_BACKGROUND)
                .detail("count", Long.toString(count))
                .build();
        return EventJson.toLine(event, UUID.randomUUID().toString(), nodeName());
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
