package org.jahia.community.securityeventlog.sink;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.IOException;
import java.nio.file.DirectoryIteratorException;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.Iterator;
import java.util.List;
import java.util.NoSuchElementException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RollingFileSinkTest {

    @Rule
    public TemporaryFolder folder = new TemporaryFolder();

    private final MutableClock clock = new MutableClock("2026-12-23T10:00:00Z");

    private RollingFileSink sink(long maxBytes, int retentionDays) {
        return new RollingFileSink(folder.getRoot().toPath().resolve("audit"), "security-events.log", maxBytes, retentionDays, clock);
    }

    private List<String> fileNames() throws IOException {
        try (Stream<Path> files = Files.list(folder.getRoot().toPath().resolve("audit"))) {
            return files.map(file -> file.getFileName().toString()).sorted().collect(Collectors.toList());
        }
    }

    @Test
    public void createsTheFolderAndAppendsEachLine() throws IOException {
        RollingFileSink sink = sink(1024, 0);

        sink.write("one");
        sink.write("two");
        sink.close();

        assertEquals(List.of("one", "two"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void createsAFileThatOnlyItsOwnerCanRead() throws IOException {
        RollingFileSink sink = sink(1024, 0);

        sink.write("one");
        sink.close();

        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(sink.activeFile())));
    }

    @Test
    public void makesEachLineReadableAsSoonAsItIsWritten() throws IOException {
        RollingFileSink sink = sink(1024, 0);

        sink.write("one");

        assertEquals(List.of("one"), Files.readAllLines(sink.activeFile()));
        sink.close();
    }

    @Test
    public void appendsToTheFileOfAnEarlierRun() throws IOException {
        RollingFileSink first = sink(1024, 0);
        first.write("one");
        first.close();
        Files.setLastModifiedTime(first.activeFile(), FileTime.from(clock.instant()));

        RollingFileSink second = sink(1024, 0);
        second.write("two");
        second.close();

        assertEquals(List.of("one", "two"), Files.readAllLines(second.activeFile()));
        assertEquals(List.of("security-events.log"), fileNames());
    }

    @Test
    public void rotatesTheFileWhenItReachesItsSizeLimit() throws IOException {
        RollingFileSink sink = sink(10, 0);

        sink.write("12345");
        sink.write("67890");
        sink.write("abcde");
        sink.close();

        assertEquals(List.of("security-events-2026-12-23.1.log", "security-events-2026-12-23.2.log", "security-events.log"), fileNames());
        assertEquals(List.of("abcde"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void writesALineLongerThanTheLimitInAFileOfItsOwn() throws IOException {
        RollingFileSink sink = sink(4, 0);

        sink.write("a-long-line");
        sink.write("b");
        sink.close();

        assertEquals(List.of("security-events-2026-12-23.1.log", "security-events.log"), fileNames());
        assertEquals(List.of("b"), Files.readAllLines(sink.activeFile()));
    }

    private Path auditFolder() {
        return folder.getRoot().toPath().resolve("audit");
    }

    private RollingFileSink sink(FilePolicy policy) {
        return new RollingFileSink(auditFolder(), "security-events.log", policy, clock);
    }

    @Test
    public void deletesTheOldestRotatedFilesWhenTheirTotalSizeIsOverTheLimit() throws IOException {
        // Each line fills a file of 10 bytes, and the rotated files may take 25 bytes together.
        RollingFileSink sink = sink(new FilePolicy(10, 0, 25, FilePolicy.OWNER_ONLY));

        for (String line : List.of("line-0001", "line-0002", "line-0003", "line-0004", "line-0005")) {
            sink.write(line);
        }
        sink.close();

        assertEquals(List.of("security-events-2026-12-23.3.log", "security-events-2026-12-23.4.log", "security-events.log"),
                fileNames());
        assertEquals(List.of("line-0005"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void keepsTheFileThatItJustLeftWhenTheTotalSizeLimitIsBelowTheSizeOfThatFile() throws IOException {
        // The rotated files may take 5 bytes together, and each one has 10 bytes.
        RollingFileSink sink = sink(new FilePolicy(10, 0, 5, FilePolicy.OWNER_ONLY));

        for (String line : List.of("line-0001", "line-0002", "line-0003")) {
            sink.write(line);
        }
        sink.close();

        // The newest rotated file stays: it holds the last events before the change of the limits.
        assertEquals(List.of("security-events-2026-12-23.2.log", "security-events.log"), fileNames());
        assertEquals(List.of("line-0002"), Files.readAllLines(auditFolder().resolve("security-events-2026-12-23.2.log")));
    }

    @Test
    public void neverDeletesAFileThatItDidNotRotate() throws IOException {
        Files.createDirectories(auditFolder());
        Path export = Files.writeString(auditFolder().resolve("security-events-2020-01-01-export.log"), "kept\n");
        Path other = Files.writeString(auditFolder().resolve("security-events-2020-01-01.1.log.gz"), "kept\n");
        RollingFileSink sink = sink(new FilePolicy(10, 1, 1, FilePolicy.OWNER_ONLY));

        sink.write("line-0001");
        sink.write("line-0002");
        sink.write("line-0003");
        sink.close();

        assertTrue(Files.exists(export));
        assertTrue(Files.exists(other));
    }

    @Test
    public void startsANewLineAfterALineThatACrashLeftUnfinished() throws IOException {
        Files.createDirectories(auditFolder());
        Path file = Files.writeString(auditFolder().resolve("security-events.log"), "{\"complete\":1}\n{\"half");
        Files.setLastModifiedTime(file, FileTime.from(clock.instant()));
        RollingFileSink sink = sink(1024, 0);

        sink.write("{\"next\":2}");
        sink.close();

        assertEquals(List.of("{\"complete\":1}", "{\"half", "{\"next\":2}"), Files.readAllLines(file));
    }

    @Test
    public void keepsTheFirstLineOfAnEmptyFileOfAnEarlierDayInTheActiveFile() throws IOException {
        Files.createDirectories(auditFolder());
        Path file = Files.createFile(auditFolder().resolve("security-events.log"));
        Files.setLastModifiedTime(file, FileTime.from(Instant.parse("2026-12-01T10:00:00Z")));
        RollingFileSink sink = sink(1024, 0);

        sink.write("one");
        sink.write("two");
        sink.close();

        assertEquals(List.of("security-events.log"), fileNames());
        assertEquals(List.of("one", "two"), Files.readAllLines(file));
    }

    @Test
    public void givesTheConfiguredPermissionsToANewFileAndToAnExistingOne() throws IOException {
        Files.createDirectories(auditFolder());
        Path existing = Files.createFile(auditFolder().resolve("security-events.log"));
        Files.setPosixFilePermissions(existing, PosixFilePermissions.fromString("rw-rw-rw-"));
        RollingFileSink sink = sink(new FilePolicy(1024, 0, 0, "rw-r-----"));

        sink.write("one");
        sink.close();

        assertEquals("rw-r-----", PosixFilePermissions.toString(Files.getPosixFilePermissions(existing)));
    }

    @Test
    public void refusesToWriteThroughASymbolicLink() throws IOException {
        Files.createDirectories(auditFolder());
        Path elsewhere = Files.createFile(folder.getRoot().toPath().resolve("elsewhere.txt"));
        Files.createSymbolicLink(auditFolder().resolve("security-events.log"), elsewhere);
        RollingFileSink sink = sink(1024, 0);

        try {
            sink.write("one");
            org.junit.Assert.fail("The sink must refuse a symbolic link");
        } catch (IOException expected) {
            // expected
        } finally {
            sink.close();
        }

        assertEquals(0, Files.size(elsewhere));
    }

    @Test
    public void rotatesTheFileWhenTheDayChanges() throws IOException {
        RollingFileSink sink = sink(1024, 0);
        sink.write("before midnight");
        Files.setLastModifiedTime(sink.activeFile(), FileTime.from(clock.instant()));

        clock.set("2026-12-24T00:00:01Z");
        sink.write("after midnight");
        sink.close();

        assertEquals(List.of("security-events-2026-12-23.1.log", "security-events.log"), fileNames());
        assertEquals(List.of("after midnight"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void rotatesAtStartAFileThatAnEarlierDayLeft() throws IOException {
        RollingFileSink first = sink(1024, 0);
        first.write("old");
        first.close();
        Files.setLastModifiedTime(first.activeFile(), FileTime.from(Instant.parse("2026-12-20T08:00:00Z")));

        RollingFileSink second = sink(1024, 0);
        second.write("new");
        second.close();

        assertEquals(List.of("security-events-2026-12-20.1.log", "security-events.log"), fileNames());
    }

    @Test
    public void deletesTheRotatedFilesThatAreOlderThanTheRetention() throws IOException {
        Path directory = folder.getRoot().toPath().resolve("audit");
        Files.createDirectories(directory);
        Files.write(directory.resolve("security-events-2026-12-01.1.log"), List.of("expired"));
        Files.write(directory.resolve("security-events-2026-12-20.1.log"), List.of("kept"));
        Files.write(directory.resolve("security-events-notadate.log"), List.of("not ours"));
        Files.write(directory.resolve("other-2026-01-01.1.log"), List.of("not ours"));
        RollingFileSink sink = sink(5, 7);

        sink.write("12345");
        sink.write("67890");
        sink.close();

        List<String> names = fileNames();
        assertFalse(names.contains("security-events-2026-12-01.1.log"));
        assertTrue(names.contains("security-events-2026-12-20.1.log"));
        assertTrue(names.contains("security-events-notadate.log"));
        assertTrue(names.contains("other-2026-01-01.1.log"));
    }

    private RollingFileSink reportingSink(FilePolicy policy) {
        return new RollingFileSink(auditFolder(), "security-events.log", policy, clock, deleted -> "deleted " + deleted.count()
                + " age " + deleted.getByAge() + " size " + deleted.getBySize() + " " + deleted.getOldestDay() + " " + deleted.getNewestDay());
    }

    private void archive(String dayAndNumber, String line) throws IOException {
        Files.createDirectories(auditFolder());
        Files.write(auditFolder().resolve("security-events-" + dayAndNumber + ".log"), List.of(line));
    }

    @Test
    public void reportsTheFilesThatItDeletedInTheFileThatFollows() throws IOException {
        archive("2026-12-01.1", "too-old");
        archive("2026-12-02.1", "too-old");
        archive("2026-12-20.1", "too-much");
        archive("2026-12-21.1", "too-much");
        // The files older than 7 days go, then the oldest ones over 6 bytes in all.
        RollingFileSink sink = reportingSink(new FilePolicy(5, 7, 6, FilePolicy.OWNER_ONLY));

        sink.write("FIRST");
        assertEquals(List.of("FIRST"), Files.readAllLines(sink.activeFile()));
        sink.write("SECOND");
        sink.close();

        assertEquals(List.of("SECOND", "deleted 4 age 2 size 2 2026-12-01 2026-12-21"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void neverDeletesAFileWhoseNameHoldsNoRealDay() throws IOException {
        archive("2026-99-98.1", "not ours");
        archive("2026-99-99.1", "not ours");
        RollingFileSink sink = reportingSink(new FilePolicy(5, 0, 1, FilePolicy.OWNER_ONLY));

        sink.write("FIRST");
        sink.write("SECOND");
        sink.close();

        assertTrue(fileNames().toString(), fileNames().containsAll(
                List.of("security-events-2026-99-98.1.log", "security-events-2026-99-99.1.log")));
        assertEquals(List.of("SECOND"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void reportsNothingWhenARotationDeletesNoFile() throws IOException {
        RollingFileSink sink = reportingSink(new FilePolicy(5, 7, 0, FilePolicy.OWNER_ONLY));

        sink.write("FIRST");
        sink.write("SECOND");
        sink.close();

        assertEquals(List.of("SECOND"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void triesTheReportAgainAfterTheNextLineWhenItFails() throws IOException {
        archive("2026-12-01.1", "too-old");
        AtomicInteger reports = new AtomicInteger();
        RollingFileSink sink = new RollingFileSink(auditFolder(), "security-events.log",
                new FilePolicy(100, 7, 0, FilePolicy.OWNER_ONLY), clock, deleted -> {
                    if (reports.incrementAndGet() == 1) {
                        throw new NoClassDefFoundError("test");
                    }
                    return "deleted " + deleted.count();
                });
        sink.write("FIRST");
        clock.set("2026-12-24T10:00:00Z");

        // The line itself is in the file: the failure of the report is no failure of the line.
        sink.write("SECOND");
        assertEquals(List.of("SECOND"), Files.readAllLines(sink.activeFile()));
        assertEquals(1, sink.pendingReports());
        sink.write("THIRD");
        assertEquals(0, sink.pendingReports());
        sink.write("FOURTH");
        sink.close();

        assertEquals(List.of("SECOND", "THIRD", "deleted 1", "FOURTH"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void touchesNoFileAfterItsWriterLeftIt() throws IOException {
        RollingFileSink sink = sink(5, 7);
        sink.write("FIRST");

        sink.abandon();

        for (int i = 0; i < 2; i++) {
            try {
                sink.write("SECOND");
                org.junit.Assert.fail("The file belongs to the next writer");
            } catch (IOException expected) {
                sink.close();
            }
        }
        assertEquals(List.of("security-events.log"), fileNames());
        assertEquals(List.of("FIRST"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void writesTheLineOfARotationWhenAnOldArchiveCannotBeDeleted() throws IOException {
        Files.createDirectories(auditFolder());
        // A folder with the name of an old archive, and a file in it: no delete of the sink can remove it.
        Path stubborn = Files.createDirectories(auditFolder().resolve("security-events-2026-12-01.1.log"));
        Files.writeString(stubborn.resolve("inside"), "kept\n");
        Path expired = Files.write(auditFolder().resolve("security-events-2026-12-02.1.log"), List.of("expired"));
        RollingFileSink sink = sink(5, 7);

        sink.write("FIRST");
        sink.write("SECOND");
        sink.close();

        assertEquals(List.of("SECOND"), Files.readAllLines(sink.activeFile()));
        assertEquals(List.of("FIRST"), Files.readAllLines(auditFolder().resolve("security-events-2026-12-23.1.log")));
        assertFalse(Files.exists(expired));
        assertTrue(Files.isDirectory(stubborn));
    }

    @Test
    public void keepsTheSizeLimitWhenAFolderHasTheNameOfAnArchive() throws IOException {
        Path stubborn = Files.createDirectories(auditFolder().resolve("security-events-2026-12-01.1.log"));
        Files.writeString(stubborn.resolve("inside"), "kept\n");
        // Each line fills a file of 10 bytes, and the rotated files may take 15 bytes together.
        RollingFileSink sink = sink(new FilePolicy(10, 0, 15, FilePolicy.OWNER_ONLY));

        for (String line : List.of("line-0001", "line-0002", "line-0003")) {
            sink.write(line);
        }
        sink.close();

        assertEquals(List.of("security-events-2026-12-01.1.log", "security-events-2026-12-23.2.log", "security-events.log"),
                fileNames());
        assertEquals(List.of("line-0003"), Files.readAllLines(sink.activeFile()));
    }

    @Test
    public void neverDeletesALinkThatHasTheNameOfAnArchive() throws IOException {
        Files.createDirectories(auditFolder());
        Path target = Files.write(folder.getRoot().toPath().resolve("elsewhere.log"), List.of("not ours"));
        Path link = Files.createSymbolicLink(auditFolder().resolve("security-events-2026-12-01.1.log"), target);
        RollingFileSink sink = sink(5, 7);

        sink.write("FIRST");
        sink.write("SECOND");
        sink.close();

        assertTrue(Files.isSymbolicLink(link));
        assertTrue(Files.exists(target));
    }

    @Test
    public void keepsEveryRotatedFileWhenTheRetentionIsZero() throws IOException {
        Path directory = folder.getRoot().toPath().resolve("audit");
        Files.createDirectories(directory);
        Files.write(directory.resolve("security-events-2020-01-01.1.log"), List.of("old"));
        RollingFileSink sink = sink(5, 0);

        sink.write("12345");
        sink.write("67890");
        sink.close();

        assertTrue(fileNames().contains("security-events-2020-01-01.1.log"));
    }

    @Test
    public void handlesAFileNameWithoutExtension() throws IOException {
        RollingFileSink sink = new RollingFileSink(folder.getRoot().toPath().resolve("audit"), "events", 5, 0, clock);

        sink.write("12345");
        sink.write("67890");
        sink.close();

        assertEquals(List.of("events", "events-2026-12-23.1"), fileNames());
    }

    /** A list of files whose read fails, as the JDK reports a read error of a folder. */
    private static DirectoryStream<Path> unreadable(DirectoryStream<Path> real) {
        return new DirectoryStream<>() {
            @Override
            public Iterator<Path> iterator() {
                return new Iterator<>() {
                    @Override
                    public boolean hasNext() {
                        throw new DirectoryIteratorException(new IOException("test: the folder cannot be read"));
                    }

                    @Override
                    public Path next() {
                        throw new NoSuchElementException();
                    }
                };
            }

            @Override
            public void close() throws IOException {
                real.close();
            }
        };
    }

    @Test
    public void writesTheLineOfARotationWhenTheFolderCannotBeReadForTheCleanup() throws IOException {
        AtomicInteger listings = new AtomicInteger();
        // The first read gives the name of the rotated file. The second one is the read of the cleanup.
        RollingFileSink.FolderListing failsAtTheSecondRead = (directory, glob) -> {
            DirectoryStream<Path> real = Files.newDirectoryStream(directory, glob);
            return listings.incrementAndGet() < 2 ? real : unreadable(real);
        };
        RollingFileSink sink = new RollingFileSink(auditFolder(), "security-events.log",
                new FilePolicy(5, 7, 0, FilePolicy.OWNER_ONLY), clock, null, failsAtTheSecondRead);

        sink.write("FIRST");
        sink.write("SECOND");
        sink.close();

        assertEquals(2, listings.get());
        assertEquals(List.of("SECOND"), Files.readAllLines(sink.activeFile()));
        assertEquals(List.of("FIRST"), Files.readAllLines(auditFolder().resolve("security-events-2026-12-23.1.log")));
    }
}
