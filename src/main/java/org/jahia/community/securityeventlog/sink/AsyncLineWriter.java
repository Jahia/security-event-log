package org.jahia.community.securityeventlog.sink;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.LockSupport;
import java.util.function.LongConsumer;
import java.util.function.LongFunction;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Writes the lines on a thread of its own, so that the thread of a request never waits for the disk.
 * The queue has a size limit. When it is full, a line is counted and left out, and the writer
 * reports the count in the log: a loss is never silent. The first report comes as soon as the thread
 * is free. While lines still wait, the next one comes after {@link #LOSS_REPORT_INTERVAL_MILLIS}.
 * A writer that stops gives the count that its file does not report, and the next writer reports it.
 */
public final class AsyncLineWriter {

    private static final Logger LOGGER = LoggerFactory.getLogger(AsyncLineWriter.class);
    private static final long POLL_MILLIS = 200;
    private static final long ERROR_LOG_INTERVAL_MILLIS = 60_000;
    /** After a failure of its loop, the thread waits this time: a failure that lasts must not make it spin. */
    private static final long ERROR_PAUSE_NANOS = TimeUnit.MILLISECONDS.toNanos(200);
    /** While lines wait, the file gets one loss report in this time at most. */
    static final long LOSS_REPORT_INTERVAL_MILLIS = 5_000;
    /** After the time to stop is over, the thread gets this time to end the write that it is in. */
    private static final long INTERRUPT_GRACE_MILLIS = 1_000;

    private final BlockingQueue<String> queue;
    /** What to run once a line is in the file. Each line holds the random identifier of its event, so no two are equal. */
    private final Map<String, Runnable> whenWritten = new ConcurrentHashMap<>();
    private final LineSink sink;
    private final LongFunction<String> lossLine;
    private final LongConsumer lateLoss;
    private final AtomicLong lost = new AtomicLong();
    /** A plain field: the code that reads and writes it must run when the server has no memory left. */
    private volatile boolean running = true;
    /** True when the time to stop is over: the thread writes no more report, and the caller has the count. */
    private volatile boolean abandoned;
    /** Guards the count that {@link #stop(long)} gives to its caller. */
    private final Object handOver = new Object();
    /** The count that the caller of {@link #stop(long)} has, or -1 before that. */
    private long handedOver = -1;
    private final Thread thread;
    private final LongSupplier clock;
    private final Runnable errorPause;
    /** The times from which the thread may log or report again. Only the writer thread uses them. */
    private long nextErrorLog;
    private long nextFatalLog;
    private long nextLossReport;

    /**
     * @param sink      where the lines go
     * @param queueSize the number of lines that can wait
     * @param lossLine  builds the line that reports a number of lines that were not written
     */
    public AsyncLineWriter(LineSink sink, int queueSize, LongFunction<String> lossLine) {
        this(sink, queueSize, lossLine, System::currentTimeMillis);
    }

    /**
     * @param sink      where the lines go
     * @param queueSize the number of lines that can wait
     * @param lossLine  builds the line that reports a number of lines that were not written
     * @param lateLoss  gets the number of events that the thread loses after {@link #stop(long)} gave
     *                  its count, when a write of a slow disk fails at last
     */
    public AsyncLineWriter(LineSink sink, int queueSize, LongFunction<String> lossLine, LongConsumer lateLoss) {
        this(sink, new ArrayBlockingQueue<>(queueSize), lossLine, System::currentTimeMillis,
                AsyncLineWriter::pauseAfterError, lateLoss);
    }

    /** For the tests: a clock of their own, in milliseconds. */
    AsyncLineWriter(LineSink sink, int queueSize, LongFunction<String> lossLine, LongSupplier clock) {
        this(sink, new ArrayBlockingQueue<>(queueSize), lossLine, clock, AsyncLineWriter::pauseAfterError);
    }

    /** For the tests: a queue that can fail, and a pause of their own after a failure. */
    AsyncLineWriter(LineSink sink, BlockingQueue<String> queue, LongFunction<String> lossLine, LongSupplier clock,
            Runnable errorPause) {
        this(sink, queue, lossLine, clock, errorPause, count -> {
            // Nobody asked for the late losses: the log of Jahia still has their number.
        });
    }

    private AsyncLineWriter(LineSink sink, BlockingQueue<String> queue, LongFunction<String> lossLine, LongSupplier clock,
            Runnable errorPause, LongConsumer lateLoss) {
        this.lateLoss = lateLoss;
        this.sink = sink;
        this.clock = clock;
        this.queue = queue;
        this.lossLine = lossLine;
        this.errorPause = errorPause;
        this.thread = new Thread(this::run, "security-event-log-writer");
        this.thread.setDaemon(true);
    }

    /** The pause of the writer thread after a failure of its loop. */
    static void pauseAfterError() {
        pause(ERROR_PAUSE_NANOS);
    }

    private static void pause(long nanos) {
        LockSupport.parkNanos(nanos);
    }

    /** Starts the writer thread. */
    public void start() {
        // The JVM links a call the first time that the call runs, and the link can need memory. This
        // empty pause links the call now, so that the pause after a failure works with no memory left.
        pause(0);
        thread.start();
    }

    /**
     * @param line a line to write
     * @return false when the queue is full, or when the writer is stopped or its thread ended: the line
     *         is counted as lost
     */
    public boolean offer(String line) {
        if (running && queue.offer(line)) {
            return true;
        }
        lost.incrementAndGet();
        return false;
    }

    /**
     * Offers a line as {@link #offer(String)} does.
     *
     * @param line   a line to write, which is not equal to another line
     * @param action runs on the writer thread once the line is in the file, and never when it is lost
     * @return false when the line is lost
     */
    public boolean offer(String line, Runnable action) {
        whenWritten.put(line, action);
        boolean accepted = offer(line);
        if (!accepted) {
            whenWritten.remove(line);
        }
        return accepted;
    }

    /** Counts an event that never became a line, so that the next loss report includes it. */
    public void countLost() {
        lost.incrementAndGet();
    }

    /**
     * Counts events that another writer lost and that no file reports, so that the next loss report
     * includes them.
     *
     * @param count the number of events; zero or less counts nothing
     */
    public void countLost(long count) {
        if (count > 0) {
            lost.addAndGet(count);
        }
    }

    /** @return the number of lines that are lost and not yet reported in the log */
    public long lostCount() {
        return lost.get();
    }

    /**
     * Stops the writer: it writes the lines that wait, then closes the sink. When the time is over,
     * the lines that still wait are lost: the writer counts them, and its file gets no report. The
     * write that the thread is in can still go on after this method: when it fails later, the thread
     * gives one more loss to the consumer of the constructor.
     *
     * @param timeoutMillis the longest time to wait for the lines that wait
     * @return the number of events that are lost and that the file of this writer does not report:
     *         the caller gives it to the next writer, or keeps it
     */
    public long stop(long timeoutMillis) {
        running = false;
        join(timeoutMillis);
        boolean alive = thread.isAlive();
        abandoned = alive;
        if (alive) {
            // Before the interrupt: the thread must open no file that the next writer uses.
            sink.abandon();
        }
        // Nobody writes the lines that still wait: the thread is late, or it ended, or it never started.
        int waiting = queue.drainTo(new ArrayList<>());
        if (waiting > 0) {
            lost.addAndGet(waiting);
            LOGGER.error("The security event log did not write every line before it stopped: {} line(s) are lost",
                    waiting);
        }
        if (alive) {
            thread.interrupt();
            // The write that the thread is in ends or fails, and a failure is one more loss to count.
            join(INTERRUPT_GRACE_MILLIS);
            if (thread.isAlive()) {
                LOGGER.error("The disk of the security event log does not answer: one write goes on after the stop, "
                        + "and nothing tells yet whether its event is in the file");
            }
        }
        synchronized (handOver) {
            handedOver = lost.get();
            return handedOver;
        }
    }

    /** @return the number of events that were lost after the caller of {@link #stop(long)} got its count */
    private long lateLosses() {
        synchronized (handOver) {
            return handedOver < 0 ? 0 : lost.get() - handedOver;
        }
    }

    private void join(long millis) {
        try {
            thread.join(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private void run() {
        try {
            while (running || !queue.isEmpty()) {
                step();
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            finish();
        }
    }

    /**
     * Waits for one line and writes it, then writes the loss report when it is due. No failure may end
     * the thread, also not a failure of the wait when the server has no memory left: the module would
     * look active and write nothing more, with nothing to report the loss. A line that the failure
     * stopped is counted as lost, the thread pauses before its next try, and the failure goes to the
     * log of Jahia.
     *
     * @throws InterruptedException when the thread must stop
     */
    @SuppressWarnings("java:S1181") // The Error is caught on purpose, counted and logged: see above.
    private void step() throws InterruptedException {
        boolean handled = true;
        try {
            String line = queue.poll(POLL_MILLIS, TimeUnit.MILLISECONDS);
            if (line != null) {
                handled = false;
                write(line);
                handled = true;
            }
            if (!abandoned && isLossReportDue()) {
                reportLoss();
            }
        } catch (RuntimeException | Error e) {
            if (!handled) {
                lost.incrementAndGet();
            }
            recoverFrom(e);
        }
    }

    /**
     * Ends the thread. A thread that ends while the writer is not stopped leaves nobody to write the
     * lines: from now on {@link #offer(String)} refuses each line and counts it, and the log of Jahia
     * says why.
     */
    private void finish() {
        boolean endedByItself = running;
        running = false;
        try {
            lost.addAndGet(sink.pendingReports());
            if (endedByItself) {
                LOGGER.error("The writer thread of the security event log ended although the log is active: "
                        + "each later event is counted as lost. Restart the module to record events again");
            }
            long unreported = lost.get();
            if (unreported > 0) {
                LOGGER.error("The security event log stops with {} lost event(s) that its file does not report: "
                        + "the next start of the log reports them", unreported);
            }
            long late = lateLosses();
            if (late > 0) {
                lateLoss.accept(late);
            }
        } finally {
            sink.close();
        }
    }

    /**
     * Closes the sink, so that it opens its file again, pauses, and logs the failure. The pause keeps
     * the thread from a loop that never waits while the failure lasts. It comes before the log call:
     * with no memory left the log call can fail too, and a failure here skips the rest. A second
     * failure is not counted: the line of the first one is counted already.
     */
    @SuppressWarnings("java:S1181") // A failure to pause or to log must not end the thread either.
    private void recoverFrom(Throwable failure) {
        try {
            sink.close();
            errorPause.run();
            long now = clock.getAsLong();
            if (now >= nextFatalLog) {
                LOGGER.error("An error hit the writer thread of the security event log: the thread goes on, "
                        + "and the file reports the events that are lost", failure);
                // Only a log call that worked starts the quiet time: one that failed is tried again at the next failure.
                nextFatalLog = now + ERROR_LOG_INTERVAL_MILLIS;
            }
        } catch (RuntimeException | Error e) {
            // Nothing more can be done now: the lost line is counted, and the next line is a new try.
        }
    }

    /** A report after each line would fill half of the file when the queue stays full. */
    private boolean isLossReportDue() {
        return lost.get() > 0 && (queue.isEmpty() || clock.getAsLong() >= nextLossReport);
    }

    private void reportLoss() {
        // The report has these events from now on: a stop during the write must not give them to the next writer.
        long count = lost.getAndSet(0);
        boolean written = false;
        try {
            written = writeQuietly(() -> lossLine.apply(count));
        } finally {
            if (!written) {
                lost.addAndGet(count);
            }
        }
        if (written) {
            nextLossReport = clock.getAsLong() + LOSS_REPORT_INTERVAL_MILLIS;
        }
    }

    private void write(String line) {
        boolean written = writeQuietly(() -> line);
        Runnable action = whenWritten.remove(line);
        if (!written) {
            lost.incrementAndGet();
        } else if (action != null) {
            runQuietly(action);
        }
    }

    /** The line is in the file: a failure of what follows must not count it as lost. */
    private static void runQuietly(Runnable action) {
        try {
            action.run();
        } catch (RuntimeException | LinkageError e) {
            LOGGER.error("A security event is in the log, but the module could not end the work that waited for it", e);
        }
    }

    private boolean writeQuietly(Supplier<String> line) {
        try {
            sink.write(line.get());
            return true;
        } catch (IOException | RuntimeException e) {
            // The sink opens its file again at the next line.
            sink.close();
            long now = clock.getAsLong();
            if (now >= nextErrorLog) {
                nextErrorLog = now + ERROR_LOG_INTERVAL_MILLIS;
                LOGGER.error("Cannot write the security event log: events are lost until this is fixed", e);
            }
            return false;
        }
    }
}
