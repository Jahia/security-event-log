package org.jahia.community.securityeventlog.sink;

import java.io.IOException;

/** Where the lines of the log go. */
public interface LineSink {

    /**
     * Writes one line and makes it durable enough for a collector to read it.
     *
     * @param line the line, without its end of line
     * @throws IOException when the line is not written
     */
    void write(String line) throws IOException;

    /** @return the number of reports of the sink itself that are not in the file yet; the writer thread asks */
    default int pendingReports() {
        return 0;
    }

    /**
     * Tells the sink that its writer left it while a write goes on, and that another sink can use the
     * same file. The write that goes on can end. From now on, each other write fails and touches no
     * file. Another thread than the one that writes calls this method.
     */
    default void abandon() {
        // A sink that shares nothing with the next one has nothing to do.
    }

    /** Releases the sink. A failure to close is not reported. */
    void close();
}
