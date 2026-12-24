package org.jahia.community.securityeventlog.sink;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongFunction;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

/**
 * Writes the lines on a thread of its own, so that the thread of a request never waits for the disk.
 * The queue has a size limit. When it is full, a line is counted and left out, and the writer
 * reports the count in the log: a loss is never silent. The first report comes as soon as the thread
 * is free. While lines still wait, the next one comes after {@link #LOSS_REPORT_INTERVAL_MILLIS}.
 */
public final class AsyncLineWriter {

    private static final Logger LOGGER = LoggerFactory.getLogger(AsyncLineWriter.class);
    private static final long POLL_MILLIS = 200;
    private static final long ERROR_LOG_INTERVAL_MILLIS = 60_000;
    /** While lines wait, the file gets one loss report in this time at most. */
    static final long LOSS_REPORT_INTERVAL_MILLIS = 5_000;

    private final BlockingQueue<String> queue;
    private final LineSink sink;
    private final LongFunction<String> lossLine;
    private final AtomicLong lost = new AtomicLong();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final Thread thread;
    private final LongSupplier clock;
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

    /** For the tests: a clock of their own, in milliseconds. */
    AsyncLineWriter(LineSink sink, int queueSize, LongFunction<String> lossLine, LongSupplier clock) {
        this.sink = sink;
        this.clock = clock;
        this.queue = new ArrayBlockingQueue<>(queueSize);
        this.lossLine = lossLine;
        this.thread = new Thread(this::run, "security-event-log-writer");
        this.thread.setDaemon(true);
    }

    /** Starts the writer thread. */
    public void start() {
        thread.start();
    }

    /**
     * @param line a line to write
     * @return false when the queue is full or the writer is stopped: the line is counted as lost
     */
    public boolean offer(String line) {
        if (running.get() && queue.offer(line)) {
            return true;
        }
        lost.incrementAndGet();
        return false;
    }

    /** Counts an event that never became a line, so that the next loss report includes it. */
    public void countLost() {
        lost.incrementAndGet();
    }

    /** @return the number of lines that are lost and not yet reported in the log */
    public long lostCount() {
        return lost.get();
    }

    /**
     * Stops the writer: it writes the lines that wait, then closes the sink.
     *
     * @param timeoutMillis the longest time to wait for the lines that wait
     */
    public void stop(long timeoutMillis) {
        running.set(false);
        try {
            thread.join(timeoutMillis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        if (thread.isAlive()) {
            LOGGER.error("The security event log did not write every line before it stopped: {} line(s) still wait",
                    queue.size());
            thread.interrupt();
        }
    }

    private void run() {
        try {
            while (running.get() || !queue.isEmpty()) {
                step(queue.poll(POLL_MILLIS, TimeUnit.MILLISECONDS));
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } finally {
            long unreported = lost.get();
            if (unreported > 0) {
                LOGGER.error("The security event log stops with {} lost event(s) that its file does not report", unreported);
            }
            sink.close();
        }
    }

    /**
     * Writes one line, then the loss report when it is due. An Error must not end the thread: the
     * module would look active and write nothing more, with nothing to report the loss. The line is
     * counted as lost, the Error goes to the log of Jahia, and the thread takes the next line.
     *
     * @param line the line to write, or null when no line waits
     */
    @SuppressWarnings("java:S1181") // The Error is caught on purpose, counted and logged: see above.
    private void step(String line) {
        boolean handled = line == null;
        try {
            if (line != null) {
                write(line);
                handled = true;
            }
            if (isLossReportDue()) {
                reportLoss();
            }
        } catch (Error e) {
            if (!handled) {
                lost.incrementAndGet();
            }
            recoverFrom(e);
        }
    }

    /** Closes the sink, so that it opens its file again, and logs the Error. A second failure here is counted already. */
    @SuppressWarnings("java:S1181") // A failure to log must not end the thread either.
    private void recoverFrom(Error error) {
        try {
            sink.close();
            long now = clock.getAsLong();
            if (now >= nextFatalLog) {
                nextFatalLog = now + ERROR_LOG_INTERVAL_MILLIS;
                LOGGER.error("An error hit the writer thread of the security event log: the thread goes on, "
                        + "and the file reports the events that are lost", error);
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
        long count = lost.get();
        if (writeQuietly(() -> lossLine.apply(count))) {
            lost.addAndGet(-count);
            nextLossReport = clock.getAsLong() + LOSS_REPORT_INTERVAL_MILLIS;
        }
    }

    private void write(String line) {
        if (!writeQuietly(() -> line)) {
            lost.incrementAndGet();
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
