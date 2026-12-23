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

/**
 * Writes the lines on a thread of its own, so that the thread of a request never waits for the disk.
 * The queue has a size limit. When it is full, a line is counted and left out, and the writer
 * reports the count in the log as soon as it can: a loss is never silent.
 */
public final class AsyncLineWriter {

    private static final Logger LOGGER = LoggerFactory.getLogger(AsyncLineWriter.class);
    private static final long POLL_MILLIS = 200;
    private static final long ERROR_LOG_INTERVAL_MILLIS = 60_000;

    private final BlockingQueue<String> queue;
    private final LineSink sink;
    private final LongFunction<String> lossLine;
    private final AtomicLong lost = new AtomicLong();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private final Thread thread;
    private long lastErrorLog;

    /**
     * @param sink      where the lines go
     * @param queueSize the number of lines that can wait
     * @param lossLine  builds the line that reports a number of lines that were not written
     */
    public AsyncLineWriter(LineSink sink, int queueSize, LongFunction<String> lossLine) {
        this.sink = sink;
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
                String line = queue.poll(POLL_MILLIS, TimeUnit.MILLISECONDS);
                if (line != null) {
                    write(line);
                }
                reportLoss();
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

    private void reportLoss() {
        long count = lost.get();
        if (count > 0 && writeQuietly(lossLine.apply(count))) {
            lost.addAndGet(-count);
        }
    }

    private void write(String line) {
        if (!writeQuietly(line)) {
            lost.incrementAndGet();
        }
    }

    private boolean writeQuietly(String line) {
        try {
            sink.write(line);
            return true;
        } catch (IOException | RuntimeException e) {
            // The sink opens its file again at the next line.
            sink.close();
            long now = System.currentTimeMillis();
            if (now - lastErrorLog >= ERROR_LOG_INTERVAL_MILLIS) {
                lastErrorLog = now;
                LOGGER.error("Cannot write the security event log: events are lost until this is fixed", e);
            }
            return false;
        }
    }
}
