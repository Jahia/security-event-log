package org.jahia.community.securityeventlog.sink;

import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class AsyncLineWriterTest {

    private static final long AWAIT_MILLIS = 5_000;

    /** A sink in memory that a test can block or break. */
    private static class MemorySink implements LineSink {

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
            synchronized (lines) {
                lines.add(line);
                lines.notifyAll();
            }
        }

        /** Waits until the sink has the line, for 5 seconds at most. */
        void awaitLine(String line) throws InterruptedException {
            long end = System.currentTimeMillis() + AWAIT_MILLIS;
            synchronized (lines) {
                long left = AWAIT_MILLIS;
                while (!lines.contains(line) && left > 0) {
                    lines.wait(left);
                    left = end - System.currentTimeMillis();
                }
            }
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

    @Test
    public void keepsWritingAfterAnErrorOfTheSinkAndReportsTheLineThatItLost() {
        AtomicBoolean failed = new AtomicBoolean();
        MemorySink sink = new MemorySink() {
            @Override
            public void write(String line) throws IOException {
                if (failed.compareAndSet(false, true)) {
                    throw new OutOfMemoryError("test: no memory for one line");
                }
                super.write(line);
            }
        };
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();

        writer.offer("one");
        writer.offer("two");
        writer.stop(5_000);

        assertTrue(sink.lines.contains("two"));
        assertTrue(sink.lines.contains("lost 1"));
        assertEquals(0, writer.lostCount());
    }

    @Test
    public void keepsWritingWhenTheLossLineCannotBeBuilt() throws InterruptedException {
        MemorySink sink = new MemorySink();
        sink.blocking = true;
        AtomicBoolean failed = new AtomicBoolean();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 1, count -> {
            if (failed.compareAndSet(false, true)) {
                throw new IllegalStateException("test: no loss line");
            }
            return "lost " + count;
        });
        writer.start();
        writer.offer("one");
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));
        writer.offer("two");
        writer.offer("three");

        sink.blocking = false;
        sink.gate.countDown();
        writer.stop(5_000);

        assertEquals(List.of("one", "two", "lost 1"), sink.lines);
        assertEquals(0, writer.lostCount());
    }

    @Test
    public void writesFewLossLinesWhenTheQueueStaysFull() throws InterruptedException {
        int offered = 200;
        AtomicInteger refused = new AtomicInteger();
        AtomicReference<AsyncLineWriter> self = new AtomicReference<>();
        // Each line that is written brings two new lines, and the queue has room for one of them.
        MemorySink sink = new MemorySink() {
            private int next;

            @Override
            public void write(String line) throws IOException {
                super.write(line);
                if (!line.startsWith("lost ") && next < offered) {
                    next += 2;
                    self.get().offer("kept " + next);
                    if (!self.get().offer("refused " + next)) {
                        refused.incrementAndGet();
                    }
                }
            }
        };
        AsyncLineWriter writer = new AsyncLineWriter(sink, 1, count -> "lost " + count, () -> 0L);
        self.set(writer);
        writer.start();

        writer.offer("first");
        sink.awaitLine("kept " + offered);
        writer.stop(5_000);

        List<String> lossLines = new ArrayList<>();
        long reported = 0;
        for (String line : sink.lines) {
            if (line.startsWith("lost ")) {
                lossLines.add(line);
                reported += Long.parseLong(line.substring("lost ".length()));
            }
        }
        assertEquals(offered / 2, refused.get());
        assertEquals(refused.get(), reported);
        // One report at the first loss, and one when the queue is empty at last.
        assertEquals(lossLines.toString(), 2, lossLines.size());
    }

    @Test
    public void reportsALossAgainWhenTheIntervalIsOverAlthoughLinesStillWait() throws InterruptedException {
        AtomicLong now = new AtomicLong();
        AtomicReference<AsyncLineWriter> self = new AtomicReference<>();
        MemorySink sink = new MemorySink() {
            @Override
            public void write(String line) throws IOException {
                super.write(line);
                if ("one".equals(line)) {
                    self.get().offer("two");
                    self.get().offer("three");
                    self.get().offer("refused");
                } else if ("two".equals(line)) {
                    self.get().offer("four");
                    self.get().offer("refused");
                    now.set(AsyncLineWriter.LOSS_REPORT_INTERVAL_MILLIS);
                }
            }
        };
        AsyncLineWriter writer = new AsyncLineWriter(sink, 2, count -> "lost " + count, now::get);
        self.set(writer);
        writer.start();

        writer.offer("one");
        sink.awaitLine("four");
        writer.stop(5_000);

        assertEquals(List.of("one", "lost 1", "two", "lost 1", "three", "four"), sink.lines);
    }
}
