package org.jahia.community.securityeventlog.sink;

import org.junit.Test;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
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
        private final CountDownLatch closedOnce = new CountDownLatch(1);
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
            closedOnce.countDown();
        }
    }

    /** A queue whose wait for a line fails a number of times, as when the server has no memory left. */
    private static class FailingQueue extends ArrayBlockingQueue<String> {

        private static final long serialVersionUID = 1L;

        private final AtomicInteger failuresLeft;
        private final transient Runnable failure;
        private final AtomicInteger polls = new AtomicInteger();

        /**
         * @param failures the number of waits that fail before the queue works
         * @param failure  throws the failure of a wait
         */
        FailingQueue(int failures, Runnable failure) {
            super(10);
            this.failuresLeft = new AtomicInteger(failures);
            this.failure = failure;
        }

        @Override
        public String poll(long timeout, TimeUnit unit) throws InterruptedException {
            polls.incrementAndGet();
            if (failuresLeft.getAndUpdate(left -> Math.max(0, left - 1)) > 0) {
                failure.run();
            }
            return super.poll(timeout, unit);
        }
    }

    private static void noMemory() {
        throw new OutOfMemoryError("test: no memory to wait for a line");
    }

    @Test
    public void tellsThatALineIsInTheFileAndNotThatALostLineIs() {
        MemorySink sink = new MemorySink();
        List<String> told = new CopyOnWriteArrayList<>();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "loss " + count);
        writer.offer("first", () -> told.add("first in " + sink.lines));
        writer.offer("second", () -> {
            throw new IllegalStateException("test: the work after the line fails");
        });
        writer.offer("third", () -> told.add("third"));
        writer.start();

        assertEquals("a failure after the write is not a lost event", 0, writer.stop(AWAIT_MILLIS));
        assertEquals(List.of("first in [first]", "third"), told);
        assertFalse(writer.offer("late", () -> told.add("late")));

        MemorySink full = new MemorySink();
        full.broken.set(true);
        AsyncLineWriter failing = new AsyncLineWriter(full, 10, count -> "loss " + count);
        failing.offer("lost", () -> told.add("lost"));
        failing.start();
        assertEquals(1, failing.stop(AWAIT_MILLIS));
        assertEquals(2, told.size());
    }

    private static void noPause() {
        // A test that does not look at the pause does not wait for it.
    }

    private static AsyncLineWriter writer(MemorySink sink, FailingQueue queue, Runnable errorPause) {
        return new AsyncLineWriter(sink, queue, count -> "lost " + count, () -> 0L, errorPause);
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
        long unreported = writer.stop(5_000);

        assertTrue(sink.lines.isEmpty());
        assertEquals(2, writer.lostCount());
        // The file could not get the report either: the caller gets the count for the next writer.
        assertEquals(2, unreported);
    }

    @Test
    public void tellsNoLossWhenItWroteEveryLineBeforeItStopped() {
        MemorySink sink = new MemorySink();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();
        writer.offer("one");

        assertEquals(0, writer.stop(5_000));
    }

    @Test
    public void countsTheLinesThatStillWaitWhenTheTimeToStopIsOver() throws InterruptedException {
        MemorySink sink = new MemorySink();
        sink.blocking = true;
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.start();
        // The first line leaves the queue and holds the writer thread in the sink.
        writer.offer("one");
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));
        writer.offer("two");
        writer.offer("three");

        long unreported = writer.stop(1);

        // Nobody writes the two lines that waited: they are lost, and the caller knows how many.
        assertEquals(2, unreported);
        assertEquals(2, writer.lostCount());
        assertFalse(sink.lines.contains("two"));
        assertFalse(sink.lines.contains("three"));
        assertTrue(sink.closedOnce.await(AWAIT_MILLIS, TimeUnit.MILLISECONDS));
    }

    /** A sink whose write goes on until the test releases it, also when the thread is interrupted. */
    private static final class StuckSink implements LineSink {

        private final CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch disk = new CountDownLatch(1);
        private final AtomicBoolean abandoned = new AtomicBoolean();
        private final boolean fails;

        StuckSink(boolean fails) {
            this.fails = fails;
        }

        @Override
        public void write(String line) throws IOException {
            entered.countDown();
            boolean answered = false;
            while (!answered) {
                try {
                    answered = disk.await(20, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    // A file system call can ignore the interrupt.
                }
            }
            if (fails) {
                throw new IOException("test: the write failed at last");
            }
        }

        @Override
        public void abandon() {
            abandoned.set(true);
        }

        @Override
        public void close() {
            // nothing to release
        }
    }

    @Test
    public void givesTheLossOfAWriteThatFailsAfterTheStop() throws InterruptedException {
        StuckSink sink = new StuckSink(true);
        java.util.concurrent.BlockingQueue<Long> late = new ArrayBlockingQueue<>(10);
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count, late::add);
        writer.start();
        writer.offer("one");
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));
        writer.offer("two");

        // The line that waits is lost. Nobody knows yet what becomes of the write.
        assertEquals(1, writer.stop(1));
        assertTrue(sink.abandoned.get());
        assertTrue(late.isEmpty());
        sink.disk.countDown();

        assertEquals(Long.valueOf(1), late.poll(AWAIT_MILLIS, TimeUnit.MILLISECONDS));
    }

    /** @return what the caller of stop got, and what came later, when the disk holds the loss report itself */
    private static List<Long> lossesOfAStuckReport(boolean fails) throws InterruptedException {
        StuckSink sink = new StuckSink(fails);
        java.util.concurrent.BlockingQueue<Long> late = new ArrayBlockingQueue<>(10);
        CountDownLatch closed = new CountDownLatch(1);
        AsyncLineWriter writer = new AsyncLineWriter(new LineSink() {
            @Override
            public void write(String line) throws IOException {
                sink.write(line);
            }

            @Override
            public void close() {
                closed.countDown();
            }
        }, 10, count -> "lost " + count, late::add);
        writer.countLost(3);
        writer.start();
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));
        long atTheStop = writer.stop(1);
        sink.disk.countDown();
        assertTrue(closed.await(AWAIT_MILLIS, TimeUnit.MILLISECONDS));
        Long later = fails ? late.poll(AWAIT_MILLIS, TimeUnit.MILLISECONDS) : late.poll();
        return later == null ? List.of(atTheStop) : List.of(atTheStop, later);
    }

    @Test
    public void countsALossOnceWhenItsReportEndsAfterTheStop() throws InterruptedException {
        // The file reports the three events: nobody else may report them again.
        assertEquals(List.of(0L), lossesOfAStuckReport(false));
        assertEquals(List.of(0L, 3L), lossesOfAStuckReport(true));
    }

    @Test
    public void countsAReportThatTheSinkCouldNotWriteBeforeItsEnd() {
        AsyncLineWriter writer = new AsyncLineWriter(new LineSink() {
            @Override
            public void write(String line) {
                // the line is in the file
            }

            @Override
            public int pendingReports() {
                return 1;
            }

            @Override
            public void close() {
                // nothing to release
            }
        }, 10, count -> "lost " + count);
        writer.start();
        writer.offer("one");

        assertEquals(1, writer.stop(5_000));
    }

    @Test
    public void givesNoLateLossWhenTheWriteEndsWell() throws InterruptedException {
        StuckSink sink = new StuckSink(false);
        java.util.concurrent.BlockingQueue<Long> late = new ArrayBlockingQueue<>(10);
        CountDownLatch closed = new CountDownLatch(1);
        AsyncLineWriter writer = new AsyncLineWriter(new LineSink() {
            @Override
            public void write(String line) throws IOException {
                sink.write(line);
            }

            @Override
            public void close() {
                closed.countDown();
            }
        }, 10, count -> "lost " + count, late::add);
        writer.start();
        writer.offer("one");
        assertTrue(sink.entered.await(5, TimeUnit.SECONDS));

        assertEquals(0, writer.stop(1));
        sink.disk.countDown();

        assertTrue(closed.await(AWAIT_MILLIS, TimeUnit.MILLISECONDS));
        assertTrue(late.isEmpty());
    }

    @Test
    public void countsTheLinesOfAWriterWhoseThreadDoesNotRun() {
        AsyncLineWriter writer = new AsyncLineWriter(new MemorySink(), 10, count -> "lost " + count);
        // The thread never started: nobody writes the lines, and the caller must know how many.
        writer.offer("one");
        writer.offer("two");

        assertEquals(2, writer.stop(1));
    }

    @Test
    public void addsTheLossesOfAnEarlierWriterToItsFirstReport() {
        MemorySink sink = new MemorySink();
        AsyncLineWriter writer = new AsyncLineWriter(sink, 10, count -> "lost " + count);
        writer.countLost(3);
        writer.countLost(0);
        writer.start();

        writer.offer("one");
        writer.stop(5_000);

        assertEquals(List.of("one", "lost 3"), sink.lines);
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

    @Test
    public void keepsWritingAfterAnErrorWhileItWaitsForALine() {
        MemorySink sink = new MemorySink();
        FailingQueue queue = new FailingQueue(1, AsyncLineWriterTest::noMemory);
        AsyncLineWriter writer = writer(sink, queue, AsyncLineWriter::pauseAfterError);
        writer.start();

        boolean accepted = writer.offer("one") && writer.offer("two");
        writer.stop(5_000);

        assertTrue(accepted);
        assertEquals(List.of("one", "two"), sink.lines);
        assertEquals(0, writer.lostCount());
    }

    @Test
    public void keepsWritingAfterAnExceptionThatNoCodeExpects() {
        MemorySink sink = new MemorySink();
        FailingQueue queue = new FailingQueue(1, () -> {
            throw new IllegalStateException("test: the queue is broken");
        });
        AsyncLineWriter writer = writer(sink, queue, AsyncLineWriterTest::noPause);
        writer.start();

        writer.offer("one");
        writer.stop(5_000);

        assertEquals(List.of("one"), sink.lines);
    }

    @Test
    public void pausesAfterEachErrorSoThatAShortageDoesNotMakeTheThreadSpin() throws InterruptedException {
        int failures = 3;
        MemorySink sink = new MemorySink();
        FailingQueue queue = new FailingQueue(failures, AsyncLineWriterTest::noMemory);
        List<Integer> waitsBeforeEachPause = new CopyOnWriteArrayList<>();
        CountDownLatch everyFailurePaused = new CountDownLatch(failures);
        AsyncLineWriter writer = writer(sink, queue, () -> {
            waitsBeforeEachPause.add(queue.polls.get());
            everyFailurePaused.countDown();
        });
        writer.start();

        boolean paused = everyFailurePaused.await(AWAIT_MILLIS, TimeUnit.MILLISECONDS);
        writer.offer("after the shortage");
        writer.stop(5_000);

        assertTrue(paused);
        // One pause after each wait that failed, and no pause after a wait that worked.
        assertEquals(List.of(1, 2, 3), waitsBeforeEachPause);
        assertEquals(List.of("after the shortage"), sink.lines);
    }

    @Test
    public void refusesALineAndCountsItWhenTheWriterThreadEndedByItself() throws InterruptedException {
        MemorySink sink = new MemorySink();
        // An interrupt that the writer did not ask for ends the thread, as the JDK requires.
        FailingQueue queue = new FailingQueue(1, () -> Thread.currentThread().interrupt());
        AsyncLineWriter writer = writer(sink, queue, AsyncLineWriterTest::noPause);
        writer.start();
        assertTrue(sink.closedOnce.await(AWAIT_MILLIS, TimeUnit.MILLISECONDS));

        boolean accepted = writer.offer("nobody writes this line");

        assertFalse(accepted);
        assertEquals(1, writer.lostCount());
    }
}
