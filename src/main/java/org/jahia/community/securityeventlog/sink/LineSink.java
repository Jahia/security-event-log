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

    /** Releases the sink. A failure to close is not reported. */
    void close();
}
