package org.jahia.community.securityeventlog.sink;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Appends lines to a file and rotates it. The active file keeps its name, so a log collector follows
 * one path. A rotation renames the active file to <code>name-yyyy-MM-dd.N.ext</code>: it happens when
 * the day changes in UTC, and when the file reaches its size limit.
 * <p>
 * One thread uses a sink: the class does not lock.
 */
public final class RollingFileSink implements LineSink {

    private static final Logger LOGGER = LoggerFactory.getLogger(RollingFileSink.class);

    private final Path directory;
    private final String baseName;
    private final String extension;
    private final Pattern rotatedName;
    private final FilePolicy policy;
    private final Clock clock;

    private Writer writer;
    private long size;
    private LocalDate day;

    /**
     * A sink with no limit of total size, whose files only the user of Jahia can read.
     *
     * @param directory     the folder of the file; it is created when it does not exist
     * @param fileName      the name of the active file
     * @param maxBytes      the size from which the file is rotated
     * @param retentionDays the number of days that a rotated file is kept; 0 keeps every file
     * @param clock         the clock that gives the day
     */
    public RollingFileSink(Path directory, String fileName, long maxBytes, int retentionDays, Clock clock) {
        this(directory, fileName, new FilePolicy(maxBytes, retentionDays, 0, FilePolicy.OWNER_ONLY), clock);
    }

    /**
     * @param directory the folder of the file; it is created when it does not exist
     * @param fileName  the name of the active file
     * @param policy    the limits and the permissions of the files
     * @param clock     the clock that gives the day
     */
    public RollingFileSink(Path directory, String fileName, FilePolicy policy, Clock clock) {
        this.directory = directory;
        int dot = fileName.lastIndexOf('.');
        this.baseName = dot > 0 ? fileName.substring(0, dot) : fileName;
        this.extension = dot > 0 ? fileName.substring(dot) : "";
        // The whole name of a file that this sink rotated: no other file of the folder is ever deleted.
        this.rotatedName = Pattern.compile(Pattern.quote(baseName) + "-(\\d{4}-\\d{2}-\\d{2})\\.(\\d{1,9})" + Pattern.quote(extension));
        this.policy = policy;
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
        if (!today.equals(day) || (size > 0 && size + line.length() + 1 > policy.getMaxFileBytes())) {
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
        createIfAbsent(file);
        applyPermissions(file);
        size = Files.size(file);
        // An empty file has no line of an earlier day to keep apart.
        day = size == 0 ? today : LocalDate.ofInstant(Files.getLastModifiedTime(file).toInstant(), ZoneOffset.UTC);
        boolean endsInsideALine = size > 0 && !endsWithNewLine(file, size);
        // A symbolic link is refused: it could send the lines to another file.
        writer = Files.newBufferedWriter(file, StandardCharsets.US_ASCII, StandardOpenOption.APPEND, LinkOption.NOFOLLOW_LINKS);
        if (endsInsideALine) {
            // A crash or a full disk left half a line: the next line must not join it.
            writer.write('\n');
            size++;
        }
    }

    /** Creates the file with its permissions, so that it never exists with wider ones. */
    private void createIfAbsent(Path file) throws IOException {
        if (Files.exists(file, LinkOption.NOFOLLOW_LINKS)) {
            return;
        }
        try {
            Files.createFile(file, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString(policy.getPermissions())));
        } catch (UnsupportedOperationException e) {
            // The file system has no POSIX permissions: the folder must protect the file.
            Files.createFile(file);
        } catch (FileAlreadyExistsException e) {
            // Another writer created it between the two calls.
        }
    }

    private void applyPermissions(Path file) throws IOException {
        if (Files.isSymbolicLink(file)) {
            return;
        }
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString(policy.getPermissions()));
        } catch (UnsupportedOperationException e) {
            // The file system has no POSIX permissions: the folder must protect the file.
        }
    }

    private static boolean endsWithNewLine(Path file, long size) throws IOException {
        try (SeekableByteChannel channel = Files.newByteChannel(file, StandardOpenOption.READ, LinkOption.NOFOLLOW_LINKS)) {
            ByteBuffer last = ByteBuffer.allocate(1);
            channel.position(size - 1);
            return channel.read(last) == 1 && last.get(0) == '\n';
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

    /**
     * The number follows the highest one of the day, also when an older file of that day was deleted:
     * a number that is used again would make a new file look like the oldest one.
     */
    private Path nextRotatedFile(LocalDate fileDay) throws IOException {
        int highest = 0;
        for (Path rotated : rotatedFiles()) {
            if (fileDay.equals(dayOf(rotated))) {
                highest = Math.max(highest, indexOf(rotated));
            }
        }
        return directory.resolve(baseName + "-" + fileDay + "." + (highest + 1) + extension);
    }

    /** Deletes the rotated files that are too old, then the oldest ones while their total size is too large. */
    private void deleteExpired(LocalDate today) throws IOException {
        if (policy.getRetentionDays() <= 0 && policy.getMaxTotalBytes() <= 0) {
            return;
        }
        List<Path> kept = new ArrayList<>();
        LocalDate oldestKept = policy.getRetentionDays() > 0 ? today.minusDays(policy.getRetentionDays()) : LocalDate.MIN;
        for (Path file : rotatedFiles()) {
            if (dayOf(file).isBefore(oldestKept)) {
                Files.deleteIfExists(file);
            } else {
                kept.add(file);
            }
        }
        if (policy.getMaxTotalBytes() > 0) {
            deleteOverTotalSize(kept);
        }
    }

    private void deleteOverTotalSize(List<Path> oldestFirst) throws IOException {
        long total = 0;
        for (Path file : oldestFirst) {
            total += Files.size(file);
        }
        int deleted = 0;
        for (Path file : oldestFirst) {
            if (total <= policy.getMaxTotalBytes()) {
                break;
            }
            total -= Files.size(file);
            Files.deleteIfExists(file);
            deleted++;
        }
        if (deleted > 0) {
            LOGGER.warn("The security event log deleted {} rotated file(s) to stay under its total size limit", deleted);
        }
    }

    /** @return the files that this sink rotated, the oldest first */
    private List<Path> rotatedFiles() throws IOException {
        List<Path> rotated = new ArrayList<>();
        try (DirectoryStream<Path> files = Files.newDirectoryStream(directory, baseName + "-*" + extension)) {
            for (Path file : files) {
                if (rotatedName.matcher(file.getFileName().toString()).matches()) {
                    rotated.add(file);
                }
            }
        }
        rotated.sort(Comparator.comparing(this::dayOf).thenComparingInt(this::indexOf));
        return rotated;
    }

    private LocalDate dayOf(Path rotated) {
        Matcher matcher = rotatedName.matcher(rotated.getFileName().toString());
        try {
            return matcher.matches() ? LocalDate.parse(matcher.group(1)) : LocalDate.MAX;
        } catch (DateTimeParseException e) {
            // Digits that are not a date: the file is never old enough to delete.
            return LocalDate.MAX;
        }
    }

    private int indexOf(Path rotated) {
        Matcher matcher = rotatedName.matcher(rotated.getFileName().toString());
        return matcher.matches() ? Integer.parseInt(matcher.group(2)) : 0;
    }
}
