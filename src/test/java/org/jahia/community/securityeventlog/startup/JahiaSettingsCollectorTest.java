package org.jahia.community.securityeventlog.startup;

import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.RecordingLog;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.json.EventJson;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class JahiaSettingsCollectorTest {

    private static final String HIDDEN_VALUE = "a-value-to-hide";

    @Rule
    public final TemporaryFolder disk = new TemporaryFolder();

    private Map<String, String> settings;
    private Path folder;
    private ReferenceFile file;
    private RecordingLog log;

    @Before
    public void setUp() {
        settings = new HashMap<>(Map.of("operatingMode", "production", "smtp.user", HIDDEN_VALUE,
                "smtp.other", HIDDEN_VALUE));
        folder = disk.getRoot().toPath().resolve("security-event-log");
        file = new ReferenceFile(folder, "node-1");
        log = new RecordingLog();
    }

    /** Starts Jahia with the current settings, and gives a log that holds the events of this start only. */
    private RecordingLog start() {
        log = new RecordingLog();
        startWith(log, file);
        return log;
    }

    private void startWith(RecordingLog target, ReferenceFile reference) {
        JahiaSettingsCollector collector = new JahiaSettingsCollector();
        collector.setEventLog(target);
        collector.compare(settings, reference);
    }

    @Test
    public void theFirstStartRecordsThatThereWasNoReference() {
        SecurityEvent event = start().single();

        assertEquals("JAHIA_SETTINGS_REFERENCE_CREATED", event.getEventType());
        assertEquals("no_reference", event.getReason());
        assertEquals(Outcome.SUCCESS, event.getOutcome());
        assertEquals("3", event.getDetail().get("settingsCount"));
    }

    @Test
    public void aStartWithTheSameSettingsRecordsNothing() {
        start();

        assertTrue(start().events().isEmpty());
    }

    @Test
    public void namesTheSettingsThatAreNewChangedAndGone() {
        start();
        settings.put("zNew", "1");
        settings.put("aNew", "1");
        settings.put("operatingMode", "development");
        settings.remove("smtp.other");

        SecurityEvent event = start().single();

        assertEquals("JAHIA_SETTINGS_CHANGED", event.getEventType());
        assertEquals("configuration", event.getCategory());
        assertEquals("settings", event.getSource());
        assertNull(event.getActor());
        assertEquals(Map.of("added", List.of("aNew", "zNew"), "changed", List.of("operatingMode"), "removed",
                List.of("smtp.other")), event.getDetailLists());
        assertEquals(Map.of("addedCount", "2", "changedCount", "1", "removedCount", "1"), event.getDetail());
        assertTrue("the change is reported once", start().events().isEmpty());
    }

    @Test
    public void neitherTheEventNorTheFileHoldsAValue() throws IOException {
        start();
        settings.put("smtp.user", HIDDEN_VALUE + "-2");
        SecurityEvent event = start().single();

        assertFalse((event.getDetail() + " " + event.getDetailLists()).contains(HIDDEN_VALUE));
        String stored = new String(Files.readAllBytes(file.getPath()), StandardCharsets.ISO_8859_1);
        assertTrue(stored.contains("smtp.user"));
        assertFalse(stored.contains(HIDDEN_VALUE));
    }

    @Test
    public void twoSettingsWithTheSameValueHaveDifferentHashes() {
        Properties entries = SettingsReference.of(settings).toProperties();

        assertNotEquals(entries.getProperty("setting.smtp.user"), entries.getProperty("setting.smtp.other"));
    }

    @Test
    public void aDamagedReferenceIsNotShownAsNoChange() throws IOException {
        for (String damage : List.of("", "format=1\n", "format=9\n", "format=1\nkey=%%\n", "format=1\nkey=AAAA\n",
                "\\u00zz=1\n")) {
            Files.createDirectories(folder);
            Files.write(file.getPath(), damage.getBytes(StandardCharsets.ISO_8859_1));

            SecurityEvent event = start().single();

            assertEquals(damage, "JAHIA_SETTINGS_REFERENCE_CREATED", event.getEventType());
            assertEquals(damage, "unreadable_reference", event.getReason());
            assertTrue("the new reference works", start().events().isEmpty());
        }
    }

    @Test
    public void aReferenceThatCannotBeSavedIsAFailure() throws IOException {
        Files.write(folder, new byte[0]);

        List<SecurityEvent> events = start().events();

        SecurityEvent last = events.get(events.size() - 1);
        assertEquals(Outcome.FAILURE, last.getOutcome());
        assertEquals("reference_not_saved", last.getReason());
    }

    @Test
    public void aStartWithTheLogOffKeepsTheOldReference() {
        start();
        settings.put("operatingMode", "development");
        RecordingLog off = new RecordingLog();
        off.configure(Map.of("enabled", "false"));
        startWith(off, file);
        assertTrue(off.events().isEmpty());

        assertEquals("JAHIA_SETTINGS_CHANGED", start().single().getEventType());
    }

    @Test
    public void eachNodeHasItsOwnReferenceInTheSameFolder() {
        start();
        RecordingLog other = new RecordingLog();

        startWith(other, new ReferenceFile(folder, "../node 2"));

        assertEquals("JAHIA_SETTINGS_REFERENCE_CREATED", other.single().getEventType());
        assertEquals(folder.resolve("jahia-settings-.._node_2.properties"),
                new ReferenceFile(folder, "../node 2").getPath());
        assertEquals(folder.resolve("jahia-settings-standalone.properties"), new ReferenceFile(folder, null).getPath());
    }

    @Test
    public void onlyTheUserOfJahiaCanReadTheFileAndNoTemporaryFileStays() throws IOException {
        start();

        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file.getPath())));
        try (Stream<Path> files = Files.list(folder)) {
            assertEquals(List.of(file.getPath()), files.collect(Collectors.toList()));
        }
    }

    @Test
    public void readsTheDefaultsOfTheProperties() {
        Properties defaults = new Properties();
        defaults.setProperty("fromDefaults", "1");
        Properties properties = new Properties(defaults);
        properties.setProperty("own", "2");
        properties.put("notAText", 3);

        assertEquals(Map.of("fromDefaults", "1", "own", "2"), JahiaSettingsCollector.textsOf(properties, properties::getProperty));
    }

    @Test
    public void comparesTheValueThatJahiaUsesAndNotItsPlaceholder() {
        Properties properties = new Properties();
        properties.setProperty("folder", "${a.system.property}");

        assertEquals(Map.of("folder", "/data"), JahiaSettingsCollector.textsOf(properties, name -> "/data"));
        assertEquals(Map.of("folder", ""), JahiaSettingsCollector.textsOf(properties, name -> null));
    }

    @Test
    public void aChangeWhoseEventIsLostIsReportedAgain() {
        start();
        settings.put("operatingMode", "development");
        RecordingLog full = new RecordingLog();
        full.stopWriting();
        startWith(full, file);
        assertEquals(1, full.events().size());

        assertEquals("JAHIA_SETTINGS_CHANGED", start().single().getEventType());
        assertTrue(start().events().isEmpty());
    }

    @Test
    public void severalEventsGiveEveryNameWhenOneLineCannot() {
        start();
        for (int i = 0; i < 150; i++) {
            settings.put(String.format("a.new.setting.with.a.rather.long.name.%03d", i), "1");
        }
        settings.remove("smtp.other");

        List<SecurityEvent> events = start().events();

        List<String> names = events.stream()
                .flatMap(event -> event.getDetailLists().getOrDefault("added", List.of()).stream())
                .collect(Collectors.toList());
        assertEquals(150, names.size());
        assertEquals("smtp.other", events.get(events.size() - 1).getDetailLists().get("removed").get(0));
        for (SecurityEvent event : events) {
            assertEquals("150", event.getDetail().get("addedCount"));
            assertEquals(Integer.toString(events.size()), event.getDetail().get("parts"));
            assertFalse(EventJson.toLine(event.toBuilder().timestamp(Instant.EPOCH).build(), "id", "node")
                    .contains("truncated"));
        }
        assertTrue(start().events().isEmpty());
    }

    @Test
    public void aLinkToAFolderWorks() throws IOException {
        Path real = disk.newFolder("elsewhere").toPath();
        Files.createSymbolicLink(folder, real);

        assertEquals("no_reference", start().single().getReason());
        assertTrue(start().events().isEmpty());
    }

    @Test
    public void aFolderInThePlaceOfTheFileIsAFailureAndLeavesNoTemporaryFile() throws IOException {
        Files.createDirectories(file.getPath().resolve("something"));

        List<SecurityEvent> events = start().events();

        assertEquals("unreadable_reference", events.get(0).getReason());
        assertEquals("reference_not_saved", events.get(1).getReason());
        try (Stream<Path> files = Files.list(folder)) {
            assertEquals(1, files.count());
        }
    }

    @Test
    public void countsALossWhenJahiaGivesNoSettings() {
        JahiaSettingsCollector collector = new JahiaSettingsCollector();
        collector.setEventLog(log);

        collector.activate();

        assertTrue(log.events().isEmpty());
        assertEquals(1, log.losses());
    }
}
