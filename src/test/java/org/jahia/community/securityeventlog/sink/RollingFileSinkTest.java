package org.jahia.community.securityeventlog.sink;

import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.List;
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
        sink.close();

        assertEquals(List.of("security-events.log"), fileNames());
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
}
