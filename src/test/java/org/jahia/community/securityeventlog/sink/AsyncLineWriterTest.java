package org.jahia.community.securityeventlog.sink;

import org.junit.Test;

import java.io.IOException;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AsyncLineWriterTest {

    /** A sink in memory that a test can block or break. */
    private static final class MemorySink implements LineSink {

        private final List<String> lines = new CopyOnWriteArrayList<>();
        private final AtomicBoolean closed = new AtomicBoolean();
        private final AtomicBoolean broken = new AtomicBoolean();
        private final CountDownLatch gate = new CountDownLatch(1);
        private final CountDownLatch entered = new CountDownLatch(1);
        private volatile boolean blocking;

        @Override
        public void write(String line) throws IOException {
            entered.countDown();
            if (blocking) {
                try {
                    gate.await(5, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            if (broken.get()) {
                throw new IOException("disk full");
            }
            lines.add(line);
        }

        @Override
        public void close() {
            closed.set(true);
        }
    }

    @Test
    public void writesTheLinesInOrderAndClosesTheSinkWhenItStops() {
        MemorySink sink = new MemorySink();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();

        writer.offer("one");
        writer.offer("two");
        writer.stop(5_000);

        assertEquals(List.of("one", "two"), sink.lines);
        assertTrue(sink.closed.get());
    }

    @Test
    public void countsALineThatTheFullQueueRefusesAndReportsTheLoss() throws InterruptedException {
        MemorySink sink = new MemorySink();
        sink.blocking = true;
        AsyncLineWriter writer = new AsyncLineWriter(sink, 1, count -> "lost " + count);
        writer.start();
        // The first line leaves the queue and holds the writer thread in the sink.
        writer.offer("one");
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));
        assertTrue(writer.offer("two"));

        boolean accepted = writer.offer("three");
        sink.blocking = false;
        sink.gate.countDown();
        writer.stop(5_000);

        assertFalse(accepted);
        // The loss is reported as soon as the writer thread is free, before the line that still waits.
        assertEquals(List.of("one", "lost 1", "two"), sink.lines);
        assertEquals(0, writer.lostCount());
    }

    @Test
    public void countsTheLinesThatTheSinkCannotWrite() {
        MemorySink sink = new MemorySink();
        sink.broken.set(true);
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();

        writer.offer("one");
        writer.offer("two");
        writer.stop(5_000);

        assertTrue(sink.lines.isEmpty());
        assertEquals(2, writer.lostCount());
    }

    @Test
    public void refusesALineAfterItStopped() {
        MemorySink sink = new MemorySink();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();
        writer.stop(5_000);

        assertFalse(writer.offer("late"));
        assertEquals(1, writer.lostCount());
    }
}
