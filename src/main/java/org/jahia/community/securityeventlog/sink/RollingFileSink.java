package org.jahia.community.securityeventlog.sink;

import java.io.IOException;
import java.io.Writer;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;

/**
 * Appends lines to a file and rotates it. The active file keeps its name, so a log collector follows
 * one path. A rotation renames the active file to <code>name-yyyy-MM-dd.N.ext</code>: it happens when
 * the day changes in UTC, and when the file reaches its size limit.
 * <p>
 * One thread uses a sink: the class does not lock.
 */
public final class RollingFileSink implements LineSink {

    private static final String OWNER_ONLY = "rw-------";
    private static final int DATE_LENGTH = 10;

    private final Path directory;
    private final String baseName;
    private final String extension;
    private final long maxBytes;
    private final int retentionDays;
    private final Clock clock;

    private Writer writer;
    private long size;
    private LocalDate day;

    /**
     * @param directory     the folder of the file; it is created when it does not exist
     * @param fileName      the name of the active file
     * @param maxBytes      the size from which the file is rotated
     * @param retentionDays the number of days that a rotated file is kept; 0 keeps every file
     * @param clock         the clock that gives the day
     */
    public RollingFileSink(Path directory, String fileName, long maxBytes, int retentionDays, Clock clock) {
        this.directory = directory;
        int dot = fileName.lastIndexOf('.');
        this.baseName = dot > 0 ? fileName.substring(0, dot) : fileName;
        this.extension = dot > 0 ? fileName.substring(dot) : "";
        this.maxBytes = maxBytes;
        this.retentionDays = retentionDays;
        this.clock = clock;
    }

    /** @return the path of the active file */
    public Path activeFile() {
        return directory.resolve(baseName + extension);
    }

    @Override
    public void write(String line) throws IOException {
        LocalDate today = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        if (writer == null) {
            open(today);
        }
        if (!today.equals(day) || (size > 0 && size + line.length() + 1 > maxBytes)) {
            rotate(today);
        }
        writer.write(line);
        writer.write('\n');
        writer.flush();
        // A line is ASCII only, so its length is its size in bytes.
        size += line.length() + 1L;
    }

    @Override
    public void close() {
        if (writer != null) {
            try {
                writer.close();
            } catch (IOException e) {
                // Nothing more to do with a file that does not close.
            }
            writer = null;
        }
    }

    private void open(LocalDate today) throws IOException {
        Files.createDirectories(directory);
        Path file = activeFile();
        boolean existed = Files.exists(file);
        if (existed) {
            day = LocalDate.ofInstant(Files.getLastModifiedTime(file).toInstant(), ZoneOffset.UTC);
            size = Files.size(file);
        } else {
            day = today;
            size = 0;
        }
        writer = Files.newBufferedWriter(file, StandardCharsets.US_ASCII, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        if (!existed) {
            restrictToOwner(file);
        }
    }

    private void rotate(LocalDate today) throws IOException {
        close();
        Path file = activeFile();
        if (Files.exists(file) && Files.size(file) > 0) {
            Files.move(file, nextRotatedFile(day), StandardCopyOption.ATOMIC_MOVE);
        }
        deleteExpired(today);
        open(today);
    }

    private Path nextRotatedFile(LocalDate fileDay) {
        int index = 1;
        Path rotated;
        do {
            rotated = directory.resolve(baseName + "-" + fileDay + "." + index + extension);
            index++;
        } while (Files.exists(rotated));
        return rotated;
    }

    private void deleteExpired(LocalDate today) throws IOException {
        if (retentionDays <= 0) {
            return;
        }
        LocalDate oldestKept = today.minusDays(retentionDays);
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, baseName + "-*" + extension)) {
            for (Path file : files) {
                LocalDate fileDay = dayOf(file.getFileName().toString());
                if (fileDay != null && fileDay.isBefore(oldestKept)) {
                    Files.deleteIfExists(file);
                }
            }
        }
    }

    /** @return the day in the name of a rotated file, or null when the name is not one of this sink */
    private LocalDate dayOf(String name) {
        int start = baseName.length() + 1;
        if (name.length() < start + DATE_LENGTH) {
            return null;
        }
        try {
            return LocalDate.parse(name.substring(start, start + DATE_LENGTH));
        } catch (DateTimeParseException e) {
            return null;
        }
    }

    private static void restrictToOwner(Path file) throws IOException {
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(OWNER_ONLY));
        } catch (UnsupportedOperationException e) {
            // The file system has no POSIX permissions: the folder must protect the file.
        }
    }
}
