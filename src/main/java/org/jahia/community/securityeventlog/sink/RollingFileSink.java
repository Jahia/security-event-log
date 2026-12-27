package org.jahia.community.securityeventlog.sink;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.Writer;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryIteratorException;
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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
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

    /** Opens the list of the files of a folder whose names match a pattern. */
    @FunctionalInterface
    interface FolderListing {

        /**
         * @param folder the folder to read
         * @param glob   the pattern of the names
         * @return the files, which the caller must close
         * @throws IOException when the folder cannot be opened
         */
        DirectoryStream<Path> open(Path folder, String glob) throws IOException;
    }

    private final Path directory;
    private final FolderListing listing;
    private final String baseName;
    private final String extension;
    private final Pattern rotatedName;
    private final FilePolicy policy;
    private final Clock clock;

    /** Builds the line that reports deleted files, or null for no report. */
    private final Function<DeletedFiles, String> deletionLine;

    /** True when the file belongs to another sink. Another thread sets it. */
    private volatile boolean abandoned;
    /** The deleted files that no line reports yet. */
    private DeletedFiles unreported = DeletedFiles.NONE;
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
        this(directory, fileName, policy, clock, null);
    }

    /**
     * @param deletionLine builds the line that the file gets when a rotation deleted older files, or
     *                     null for no line
     */
    RollingFileSink(Path directory, String fileName, FilePolicy policy, Clock clock, Function<DeletedFiles, String> deletionLine) {
        this(directory, fileName, policy, clock, deletionLine, Files::newDirectoryStream);
    }

    /** For the tests: a listing of the folder that can fail. */
    RollingFileSink(Path directory, String fileName, FilePolicy policy, Clock clock, Function<DeletedFiles, String> deletionLine,
            FolderListing listing) {
        this.deletionLine = deletionLine;
        this.directory = directory;
        this.listing = listing;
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
    public void abandon() {
        abandoned = true;
    }

    private void checkOwnsTheFile() throws IOException {
        if (abandoned) {
            throw new IOException("The writer of this file was stopped, and the file belongs to the next writer");
        }
    }

    @Override
    public void write(String line) throws IOException {
        checkOwnsTheFile();
        LocalDate today = LocalDate.now(clock.withZone(ZoneOffset.UTC));
        if (writer == null) {
            open(today);
        }
        if (!today.equals(day) || (size > 0 && size + line.length() + 1 > policy.getMaxFileBytes())) {
            rotate(today);
        }
        append(line);
        if (pendingReports() > 0) {
            reportDeletedFiles();
        }
    }

    private void append(String line) throws IOException {
        writer.write(line);
        writer.write('\n');
        writer.flush();
        // A line is ASCII only, so its length is its size in bytes.
        size += line.length() + 1L;
    }

    @Override
    public int pendingReports() {
        return deletionLine != null && unreported.count() > 0 ? 1 : 0;
    }

    /**
     * The line of the event is in the file already, so a failure here is no failure of that line. The
     * report then waits for the next line.
     */
    private void reportDeletedFiles() {
        try {
            append(deletionLine.apply(unreported));
            unreported = DeletedFiles.NONE;
        } catch (IOException | RuntimeException | LinkageError e) {
            LOGGER.warn("The security event log cannot report {} deleted file(s) yet", unreported.count(), e);
            if (e instanceof IOException) {
                // The file can hold a part of the report: it is opened again, and the next line starts apart.
                close();
            }
        }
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
        checkOwnsTheFile();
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
        checkOwnsTheFile();
        Path file = activeFile();
        if (Files.exists(file) && Files.size(file) > 0) {
            Files.move(file, nextRotatedFile(day), StandardCopyOption.ATOMIC_MOVE);
        }
        // The new file comes first: a failure of the cleanup must not lose the line that waits.
        open(today);
        deleteExpired(today);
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

    /**
     * Deletes the rotated files that are too old, then the oldest ones while their total size is too
     * large. A file that cannot be deleted stays, with a warning, and the other files are still handled.
     */
    private void deleteExpired(LocalDate today) {
        if (policy.getRetentionDays() <= 0 && policy.getMaxTotalBytes() <= 0) {
            return;
        }
        int before = unreported.count();
        List<Path> kept = new ArrayList<>();
        LocalDate oldestKept = policy.getRetentionDays() > 0 ? today.minusDays(policy.getRetentionDays()) : LocalDate.MIN;
        for (Path file : archives()) {
            if (dayOf(file).isBefore(oldestKept)) {
                if (delete(file)) {
                    unreported = unreported.plusOneByAge(dayOf(file));
                }
            } else {
                kept.add(file);
            }
        }
        if (policy.getMaxTotalBytes() > 0) {
            deleteOverTotalSize(kept);
        }
        int deleted = unreported.count() - before;
        if (deleted > 0) {
            LOGGER.warn("The security event log deleted {} rotated file(s) to stay under its limits of age and of total size", deleted);
        }
    }

    /**
     * The newest rotated file always stays, also when it alone is over the limit. It holds the last
     * events before the active file, such as the change of the limits that makes the module delete
     * the older files.
     */
    private void deleteOverTotalSize(List<Path> oldestFirst) {
        Map<Path, Long> sizes = new LinkedHashMap<>();
        long total = 0;
        for (Path file : oldestFirst) {
            long fileSize = sizeOf(file);
            sizes.put(file, fileSize);
            total += fileSize;
        }
        Path newest = oldestFirst.isEmpty() ? null : oldestFirst.get(oldestFirst.size() - 1);
        for (Map.Entry<Path, Long> archive : sizes.entrySet()) {
            if (total <= policy.getMaxTotalBytes() || archive.getKey().equals(newest)) {
                break;
            }
            if (delete(archive.getKey())) {
                total -= archive.getValue();
                unreported = unreported.plusOneBySize(dayOf(archive.getKey()));
            }
        }
    }

    /**
     * @return the rotated files that the cleanup may delete, the oldest first: regular files only, so
     *         never a folder or a symbolic link that has the name of a rotated file
     */
    private List<Path> archives() {
        List<Path> regular = new ArrayList<>();
        try {
            for (Path file : rotatedFiles()) {
                if (Files.isRegularFile(file, LinkOption.NOFOLLOW_LINKS)) {
                    regular.add(file);
                }
            }
        } catch (IOException e) {
            LOGGER.warn("The security event log cannot list its rotated files in {}: no old file is deleted", directory, e);
        }
        return regular;
    }

    private static long sizeOf(Path file) {
        try {
            return Files.size(file);
        } catch (IOException e) {
            // The file left the folder after the list was read: it takes no room.
            return 0;
        }
    }

    /** @return true when the file is not there any more */
    private static boolean delete(Path file) {
        try {
            Files.deleteIfExists(file);
            return true;
        } catch (IOException | SecurityException e) {
            LOGGER.warn("The security event log cannot delete its rotated file {}: delete it by hand", file, e);
            return false;
        }
    }

    /** @return the files that this sink rotated, the oldest first */
    private List<Path> rotatedFiles() throws IOException {
        List<Path> rotated = new ArrayList<>();
        try (DirectoryStream<Path> files = listing.open(directory, baseName + "-*" + extension)) {
            for (Path file : files) {
                // The name of a file that this sink rotated holds a real day.
                if (!dayOf(file).equals(LocalDate.MAX)) {
                    rotated.add(file);
                }
            }
        } catch (DirectoryIteratorException e) {
            // The loop over the files reports a read error of the folder with this exception.
            throw e.getCause();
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
