package org.jahia.community.securityeventlog.sink;

import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.junit.After;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.mockito.Mockito.mock;

public class SecurityEventLogImplTest {

    private static final long STATE_POLL_MILLIS = 5;

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private final MutableClock clock = new MutableClock("2026-12-23T10:00:00Z");
    private final List<String> lines = new CopyOnWriteArrayList<>();
    private final List<Settings> opened = new ArrayList<>();

    private final LineSink memory = new LineSink() {
        @Override
        public void write(String line) {
            lines.add(line);
        }

        @Override
        public void close() {
            // nothing to release
        }
    };

    @After
    public void clearThread() {
        RequestContext.restore(null);
        System.clearProperty("cluster.node.serverId");
    }

    private SecurityEventLogImpl log() {
        return new SecurityEventLogImpl(clock, settings -> {
            opened.add(settings);
            return memory;
        });
    }

    private static SecurityEvent event(String type) {
        return SecurityEvent.builder(type, "c", "s").build();
    }

    @Test
    public void reportsItsStartAndItsStopInTheLog() {
        SecurityEventLogImpl log = log();

        log.activate(new HashMap<>());
        log.deactivate();

        assertEquals(2, lines.size());
        assertTrue(lines.get(0).contains("\"eventType\":\"AUDIT_LOG_STARTED\""));
        assertTrue(lines.get(1).contains("\"eventType\":\"AUDIT_LOG_STOPPED\""));
    }

    @Test
    public void writesAnEventWithTheTimeTheNodeAndTheRequestContext() {
        System.setProperty("cluster.node.serverId", "node-a");
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        RequestContext.open(mock(HttpServletRequest.class), "203.0.113.9", "alice");

        log.recordEvent(event("USER_CREATED"));
        log.deactivate();

        String line = lines.get(1);
        assertTrue(line, line.startsWith("{\"timestamp\":\"2026-12-23T10:00:00.000Z\",\"schemaVersion\":\"2.0\",\"eventId\":\""));
        assertTrue(line, line.contains("\"actor\":\"alice\""));
        assertTrue(line, line.contains("\"sourceIp\":\"203.0.113.9\""));
        assertTrue(line, line.contains("\"node\":\"node-a\""));
        assertTrue(line, line.contains("\"context\":\"request\""));
    }

    @Test
    public void recordsNothingWhenItIsDisabled() {
        SecurityEventLogImpl log = log();

        log.activate(Map.of("enabled", "false"));
        log.recordEvent(event("USER_CREATED"));
        log.deactivate();

        assertTrue(lines.isEmpty());
        assertTrue(opened.isEmpty());
        assertFalse(log.settings().isEnabled());
    }

    private static SecurityEvent ownEvent(String type) {
        return SecurityEvent.builder(type, "audit-log", "security-event-log").build();
    }

    @Test
    public void keepsAnEventAboutTheLogItselfWhileItIsDisabledAndWritesItWhenTheLogIsOnAgain() {
        SecurityEventLogImpl log = log();
        log.activate(Map.of("enabled", "false"));
        RequestContext.open(mock(HttpServletRequest.class), "203.0.113.9", "alice");

        log.recordEvent(ownEvent("AUDIT_LOG_SETTINGS_SAVED"));
        log.recordEvent(event("USER_CREATED"));
        RequestContext.restore(null);
        clock.set("2026-12-23T11:00:00Z");
        log.modified(Map.of("enabled", "true"));
        log.deactivate();

        assertEquals(lines.toString(), 3, lines.size());
        // The event keeps the time and the user of the moment when it was recorded.
        assertTrue(lines.get(0), lines.get(0).startsWith("{\"timestamp\":\"2026-12-23T10:00:00.000Z\""));
        assertTrue(lines.get(0), lines.get(0).contains("\"eventType\":\"AUDIT_LOG_SETTINGS_SAVED\""));
        assertTrue(lines.get(0), lines.get(0).contains("\"actor\":\"alice\""));
        assertTrue(lines.get(1), lines.get(1).startsWith("{\"timestamp\":\"2026-12-23T11:00:00.000Z\""));
        assertTrue(lines.get(1), lines.get(1).contains("\"eventType\":\"AUDIT_LOG_SETTINGS_CHANGED\""));
        assertTrue(lines.get(2), lines.get(2).contains("\"eventType\":\"AUDIT_LOG_STOPPED\""));
    }

    @Test
    public void keepsTheNewestEventsWhileItIsDisabledAndCountsTheOthersAsLost() {
        SecurityEventLogImpl log = log();
        log.activate(Map.of("enabled", "false"));

        for (int i = 0; i < SecurityEventLogImpl.MAX_HELD_LINES + 3; i++) {
            log.recordEvent(SecurityEvent.builder("AUDIT_LOG_SETTINGS_SAVED", "audit-log", "security-event-log")
                    .target("save-" + i).build());
        }
        log.modified(Map.of("enabled", "true"));
        log.deactivate();

        List<String> saved = lines.stream().filter(line -> line.contains("\"eventType\":\"AUDIT_LOG_SETTINGS_SAVED\""))
                .collect(Collectors.toList());
        assertEquals(SecurityEventLogImpl.MAX_HELD_LINES, saved.size());
        // The last save is the one that turns the log on again: the log keeps the newest events.
        assertTrue(saved.get(0), saved.get(0).contains("\"target\":\"save-3\""));
        assertTrue(saved.get(saved.size() - 1).contains("\"target\":\"save-" + (SecurityEventLogImpl.MAX_HELD_LINES + 2) + "\""));
        String lost = lines.stream().filter(line -> line.contains("\"eventType\":\"AUDIT_EVENTS_LOST\"")).findFirst().orElse("");
        assertTrue(lines.toString(), lost.contains("\"count\":\"3\""));
    }

    @Test
    public void countsTheEventsThatWaitedWhenItStopsBeforeTheLogIsOnAgain() {
        SecurityEventLogImpl log = log();
        log.activate(Map.of("enabled", "false"));
        log.recordEvent(ownEvent("AUDIT_LOG_SETTINGS_SAVED"));
        log.recordEvent(ownEvent("AUDIT_LOG_SETTINGS_SAVED"));

        log.deactivate();
        log.activate(new HashMap<>());
        log.deactivate();

        // The same instance reports them at its next start. A new instance cannot know them.
        assertEquals(0, lines.stream().filter(line -> line.contains("AUDIT_LOG_SETTINGS_SAVED")).count());
        String lost = lines.stream().filter(line -> line.contains("\"eventType\":\"AUDIT_EVENTS_LOST\"")).findFirst().orElse("");
        assertTrue(lines.toString(), lost.contains("\"count\":\"2\""));
    }

    @Test
    public void keepsNoEventAfterItStopped() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        log.deactivate();

        log.recordEvent(ownEvent("AUDIT_LOG_SETTINGS_SAVED"));
        log.activate(new HashMap<>());
        log.deactivate();

        assertEquals(0, lines.stream().filter(line -> line.contains("AUDIT_LOG_SETTINGS_SAVED")).count());
    }

    @Test
    public void ignoresANullEventAndAnEventAfterItStopped() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());

        log.recordEvent(null);
        log.deactivate();
        log.recordEvent(event("USER_CREATED"));

        assertEquals(2, lines.size());
    }

    @Test
    public void appliesNewSettingsAndReportsTheChange() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());

        log.modified(Map.of("queueSize", "500"));
        log.deactivate();

        assertEquals(2, opened.size());
        assertEquals(500, log.settings().getQueueSize());
        assertTrue(lines.get(1).contains("\"eventType\":\"AUDIT_LOG_SETTINGS_CHANGED\""));
    }

    @Test
    public void tellsTheFileThatItLeavesWhenTheLogIsDisabled() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        Map<String, Object> disabled = new HashMap<>();
        disabled.put("enabled", "false");

        log.modified(disabled);
        log.recordEvent(event("USER_CREATED"));

        assertEquals(2, lines.size());
        assertTrue(lines.get(0), lines.get(0).contains("AUDIT_LOG_STARTED"));
        assertTrue(lines.get(1), lines.get(1).contains("AUDIT_LOG_SETTINGS_CHANGED"));
    }

    @Test
    public void tellsTheOldFileAndTheNewFileWhenTheFileChanges() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        Map<String, Object> moved = new HashMap<>();
        moved.put("fileName", "other.log");

        log.modified(moved);
        log.deactivate();

        assertEquals(4, lines.size());
        assertTrue(lines.get(1), lines.get(1).contains("AUDIT_LOG_SETTINGS_CHANGED"));
        assertTrue(lines.get(2), lines.get(2).contains("AUDIT_LOG_SETTINGS_CHANGED"));
        assertTrue(lines.get(3), lines.get(3).contains("AUDIT_LOG_STOPPED"));
    }

    @Test
    public void losesNoEventThatAnotherThreadRecordsWhileTheSettingsChange() throws InterruptedException {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        int events = 500;
        Thread recorder = new Thread(() -> {
            for (int i = 0; i < events; i++) {
                log.recordEvent(event("USER_CREATED"));
            }
        });

        recorder.start();
        for (int i = 0; i < 5; i++) {
            Map<String, Object> changed = new HashMap<>();
            changed.put("queueSize", Integer.toString(1000 + i));
            log.modified(changed);
        }
        recorder.join(10_000);
        log.deactivate();

        assertEquals(events, lines.stream().filter(line -> line.contains("USER_CREATED")).count());
    }

    @Test
    public void staysStoppedWhenNoSinkCanBeOpened() {
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> null);

        log.activate(new HashMap<>());
        log.recordEvent(event("USER_CREATED"));
        log.deactivate();

        assertTrue(lines.isEmpty());
    }

    @Test
    public void writesToAFileInTheConfiguredFolder() throws IOException {
        Path directory = folder.getRoot().toPath().resolve("logs");
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, null);

        log.activate(Map.of("directory", directory.toString(), "fileName", "audit.json"));
        log.recordEvent(event("USER_CREATED"));
        log.deactivate();

        List<String> written = Files.readAllLines(directory.resolve("audit.json"));
        assertEquals(3, written.size());
        assertTrue(written.get(1).contains("\"eventType\":\"USER_CREATED\""));
    }

    @Test
    public void recordsNothingWhenNoFolderIsKnown() {
        String saved = System.getProperty("jahia.log.dir");
        System.clearProperty("jahia.log.dir");
        try {
            SecurityEventLogImpl log = new SecurityEventLogImpl();

            Path workingFolderFile = Path.of("security-events.log");
            boolean existedBefore = Files.exists(workingFolderFile);

            log.activate(new HashMap<>());
            log.recordEvent(event("USER_CREATED"));
            log.deactivate();

            assertTrue(log.settings().isEnabled());
            // No folder: the log must not fall back on the working folder of the server.
            assertEquals(existedBefore, Files.exists(workingFolderFile));
        } finally {
            if (saved != null) {
                System.setProperty("jahia.log.dir", saved);
            }
        }
    }

    @Test
    public void countsAnEventWhoseLineCannotBeBuiltAsLostAndNeverFailsTheCaller() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());
        // No formatter can write the year of this time.
        SecurityEvent impossible = SecurityEvent.builder("USER_CREATED", "c", "s").timestamp(Instant.MAX).build();

        log.recordEvent(impossible);
        log.recordEvent(event("GROUP_CREATED"));
        log.deactivate();

        assertEquals(1, lines.stream().filter(line -> line.contains("GROUP_CREATED")).count());
        List<String> lossLines = lines.stream().filter(line -> line.contains("AUDIT_EVENTS_LOST")).collect(Collectors.toList());
        assertEquals(lines.toString(), 1, lossLines.size());
        assertTrue(lossLines.get(0), lossLines.get(0).contains("\"count\":\"1\""));
    }

    /** Waits until the thread waits for another one with a time limit, for 5 seconds at most. */
    private static void awaitTimedWait(Thread thread) throws InterruptedException {
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        while (thread.isAlive() && thread.getState() != Thread.State.TIMED_WAITING && System.nanoTime() < end) {
            thread.join(STATE_POLL_MILLIS);
        }
    }

    @Test
    public void letsAnEventInWhileAChangeOfSettingsWaitsForADiskThatDoesNotAnswer() throws InterruptedException {
        CountDownLatch disk = new CountDownLatch(1);
        CountDownLatch stuck = new CountDownLatch(1);
        LineSink stuckSink = new LineSink() {
            @Override
            public void write(String line) throws IOException {
                stuck.countDown();
                try {
                    if (!disk.await(20, TimeUnit.SECONDS)) {
                        throw new IOException("test: the disk never answered");
                    }
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                lines.add(line);
            }

            @Override
            public void close() {
                // nothing to release
            }
        };
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> stuckSink);
        log.activate(new HashMap<>());
        assertTrue(stuck.await(5, TimeUnit.SECONDS));
        Thread change = new Thread(() -> log.modified(Map.of("queueSize", "500")));
        change.start();
        // The change must wait for the writer thread, which waits for the disk.
        awaitTimedWait(change);
        assertEquals(Thread.State.TIMED_WAITING, change.getState());

        long before = System.nanoTime();
        log.recordEvent(event("USER_CREATED"));
        long waitedMillis = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - before);
        disk.countDown();
        change.join(20_000);
        log.deactivate();

        assertTrue("recordEvent() waited " + waitedMillis + " ms", waitedMillis < 500);
        assertEquals(lines.toString(), 1, lines.stream().filter(line -> line.contains("USER_CREATED")).count());
    }

    @Test
    public void stopsTheOldWriterWhenTheNewOneCannotBeBuilt() {
        AtomicBoolean oldSinkClosed = new AtomicBoolean();
        LineSink oldSink = new LineSink() {
            @Override
            public void write(String line) {
                lines.add(line);
            }

            @Override
            public void close() {
                oldSinkClosed.set(true);
            }
        };
        AtomicInteger sinks = new AtomicInteger();
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> {
            if (sinks.incrementAndGet() > 1) {
                throw new IllegalStateException("test: no sink for the new settings");
            }
            return oldSink;
        });
        log.activate(new HashMap<>());
        Map<String, Object> changed = Map.of("queueSize", "500");

        assertThrows(IllegalStateException.class, () -> log.modified(changed));

        // The old writer wrote the line that waited, then its thread ended and closed the sink.
        assertTrue(oldSinkClosed.get());
        assertEquals(lines.toString(), 1, lines.size());
        assertTrue(lines.get(0), lines.get(0).contains("AUDIT_LOG_STARTED"));
    }

    private static LineSink brokenSink() {
        return new LineSink() {
            @Override
            public void write(String line) throws IOException {
                throw new IOException("test: the disk is full");
            }

            @Override
            public void close() {
                // nothing to release
            }
        };
    }

    private List<String> lossLines() {
        return lines.stream().filter(line -> line.contains("AUDIT_EVENTS_LOST")).collect(Collectors.toList());
    }

    @Test
    public void countsALossThatACollectorReports() {
        SecurityEventLogImpl log = log();
        log.activate(new HashMap<>());

        log.recordLoss();
        log.recordLoss();
        log.deactivate();

        assertEquals(lines.toString(), 1, lossLines().size());
        assertTrue(lossLines().get(0), lossLines().get(0).contains("\"count\":\"2\""));
    }

    @Test
    public void ignoresALossWhenNothingIsRecorded() {
        SecurityEventLogImpl log = log();
        log.activate(Map.of("enabled", "false"));

        log.recordLoss();
        log.modified(new HashMap<>());
        log.deactivate();

        assertTrue(lines.toString(), lossLines().isEmpty());
    }

    @Test
    public void reportsInTheNextFileTheEventsThatTheOldWriterCouldNotWrite() {
        AtomicInteger sinks = new AtomicInteger();
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> sinks.incrementAndGet() == 1 ? brokenSink() : memory);
        log.activate(new HashMap<>());
        log.recordEvent(event("USER_CREATED"));

        log.modified(Map.of("queueSize", "500"));
        log.deactivate();

        // The first writer lost its start event and the event of the user, and its file has no report.
        assertEquals(lines.toString(), 1, lossLines().size());
        assertTrue(lossLines().get(0), lossLines().get(0).contains("\"count\":\"2\""));
    }

    @Test
    public void keepsTheLossesOfAStopForTheNextStart() {
        AtomicInteger sinks = new AtomicInteger();
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> sinks.incrementAndGet() == 1 ? brokenSink() : memory);
        log.activate(new HashMap<>());
        // The stop event is lost too: three events in all.
        log.recordEvent(event("USER_CREATED"));
        log.deactivate();

        log.activate(new HashMap<>());
        log.deactivate();

        assertEquals(lines.toString(), 1, lossLines().size());
        assertTrue(lossLines().get(0), lossLines().get(0).contains("\"count\":\"3\""));
    }

    @Test
    public void reportsInTheNextFileAWriteThatFailsAfterTheChangeOfTheSettings() throws InterruptedException {
        CountDownLatch disk = new CountDownLatch(1);
        CountDownLatch over = new CountDownLatch(1);
        LineSink stuck = new LineSink() {
            @Override
            public void write(String line) throws IOException {
                boolean answered = false;
                while (!answered) {
                    try {
                        answered = disk.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        // A file system call can ignore the interrupt.
                    }
                }
                throw new IOException("test: the write failed at last");
            }

            @Override
            public void close() {
                over.countDown();
            }
        };
        AtomicInteger sinks = new AtomicInteger();
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, settings -> sinks.incrementAndGet() == 1 ? stuck : memory, 1);
        log.activate(new HashMap<>());

        log.modified(Map.of("queueSize", "500"));
        disk.countDown();
        assertTrue(over.await(5, TimeUnit.SECONDS));
        long end = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        synchronized (lines) {
            while (lossLines().isEmpty() && System.nanoTime() < end) {
                lines.wait(50);
            }
        }
        log.deactivate();

        assertEquals(lines.toString(), 1, lossLines().size());
        assertTrue(lossLines().get(0), lossLines().get(0).contains("\"count\":\"1\""));
    }

    @Test
    public void recordsTheFilesThatTheCleanupDeletes() throws IOException {
        java.nio.file.Path directory = folder.getRoot().toPath();
        java.nio.file.Files.write(directory.resolve("security-events-2026-12-01.1.log"), List.of("old"));
        SecurityEventLogImpl log = new SecurityEventLogImpl(clock, null);
        log.activate(Map.of("directory", directory.toString(), "retentionDays", "7"));
        log.deactivate();
        clock.set("2026-12-24T10:00:00Z");

        log.activate(Map.of("directory", directory.toString(), "retentionDays", "7"));
        log.deactivate();

        List<String> file = java.nio.file.Files.readAllLines(directory.resolve("security-events.log"));
        assertEquals(file.toString(), 3, file.size());
        String line = file.get(1);
        assertTrue(line, line.contains("\"eventType\":\"AUDIT_LOG_FILES_DELETED\",\"category\":\"audit-log\",\"outcome\":\"success\""));
        assertTrue(line, line.contains("\"context\":\"background\""));
        assertTrue(line, line.contains("\"detail\":{\"count\":\"1\",\"byAge\":\"1\",\"bySize\":\"0\","
                + "\"oldestDay\":\"2026-12-01\",\"newestDay\":\"2026-12-01\"}"));
    }

    @Test
    public void namesTheKeysWhoseValueIsNotValidWhenItStarts() {
        SecurityEventLogImpl log = log();
        log.activate(Map.of("queueSize", "many", "watchedRequests", "LOGIN_SUCCESS:GET:/x"));
        log.modified(new HashMap<>());
        log.deactivate();

        assertTrue(lines.get(0), lines.get(0).contains("AUDIT_LOG_STARTED"));
        assertTrue(lines.get(0), lines.get(0).contains("\"invalidKeys\":["));
        assertTrue(lines.get(0), lines.get(0).contains("\"queueSize\"") && lines.get(0).contains("\"watchedRequests\""));
        assertFalse(lines.get(0), lines.get(0).contains("many"));
        assertFalse(lines.get(1), lines.get(1).contains("invalidKeys"));
    }
}
