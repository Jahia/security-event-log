package org.jahia.community.securityeventlog.admin;

import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.json.FieldCleaner;
import org.junit.Before;
import org.junit.Test;
import org.mockito.ArgumentCaptor;
import org.osgi.service.cm.Configuration;
import org.osgi.service.cm.ConfigurationAdmin;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Dictionary;
import java.util.Hashtable;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

public class SettingsServiceTest {

    private static final String FILE_KEY = "felix.fileinstall.filename";

    private final ConfigurationAdmin configurationAdmin = mock(ConfigurationAdmin.class);
    private final Configuration configuration = mock(Configuration.class);
    private final RecordingLog log = new RecordingLog();
    private boolean allowed = true;
    private SettingsService service;

    @Before
    public void setUp() throws IOException {
        when(configurationAdmin.getConfiguration(Settings.PID, "?")).thenReturn(configuration);
        service = new SettingsService(configurationAdmin, log, () -> allowed, "/var/log/jahia");
    }

    private void store(String... keysAndValues) {
        Dictionary<String, Object> stored = new Hashtable<>();
        stored.put("service.pid", Settings.PID);
        stored.put(FILE_KEY, "file:/etc/org.jahia.community.securityeventlog.cfg");
        for (int i = 0; i < keysAndValues.length; i += 2) {
            stored.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        when(configuration.getProperties()).thenReturn(stored);
    }

    @SuppressWarnings("unchecked")
    private Dictionary<String, Object> written() throws IOException {
        ArgumentCaptor<Dictionary<String, Object>> captor = ArgumentCaptor.forClass(Dictionary.class);
        verify(configuration).update(captor.capture());
        return captor.getValue();
    }

    @Test
    public void readsTheStoredSettingsAndTheLogFile() {
        store("maxFileSizeMb", "5", "fileName", "sec.log");

        StoredSettings stored = service.read();

        assertEquals(5, stored.getSettings().getMaxFileSizeMb());
        assertEquals("/var/log/jahia/sec.log", stored.getLogFile());
    }

    @Test
    public void readsTheDefaultsWhenNoConfigurationIsStored() {
        when(configuration.getProperties()).thenReturn(null);

        StoredSettings stored = service.read();

        assertTrue(stored.getSettings().isEnabled());
        assertEquals("/var/log/jahia/security-events.log", stored.getLogFile());
    }

    @Test
    public void givesTheFolderOfTheConfigurationInTheLogFile() {
        store("directory", "/data/audit/../audit");

        assertEquals("/data/audit/security-events.log", service.read().getLogFile());
    }

    @Test
    public void givesNoLogFileWhenNoFolderIsKnown() {
        service = new SettingsService(configurationAdmin, log, () -> allowed, "");
        store();

        assertNull(service.read().getLogFile());
    }

    @Test
    public void refusesToReadWithoutThePermission() {
        allowed = false;

        try {
            service.read();
            fail("A user without the permission must not read the settings");
        } catch (SecurityException expected) {
            // the service refuses
        }
    }

    @Test
    public void refusesToSaveWithoutThePermission() throws IOException {
        allowed = false;
        store();

        SettingsUpdate update = SettingsUpdate.builder().enabled(false).build();

        assertThrows(SecurityException.class, () -> service.save(update));
        verify(configuration, never()).update(any());
        assertTrue(log.events.isEmpty());
    }

    @Test
    public void writesOnlyTheKeysOfTheUpdateAndKeepsTheOthers() throws IOException {
        store("directory", "/data/audit", "fileName", "sec.log", "filePermissions", "rw-r-----", "maxFileSizeMb", "5",
                "retentionDays", "30");

        SaveResult result = service.save(SettingsUpdate.builder().maxFileSizeMb(20).build());

        assertTrue(result.isSaved());
        assertEquals(Collections.singletonList("maxFileSizeMb"), result.getChangedKeys());
        Dictionary<String, Object> written = written();
        assertEquals("20", written.get("maxFileSizeMb"));
        assertEquals("30", written.get("retentionDays"));
        assertEquals("/data/audit", written.get("directory"));
        assertEquals("sec.log", written.get("fileName"));
        assertEquals("rw-r-----", written.get("filePermissions"));
        assertEquals("file:/etc/org.jahia.community.securityeventlog.cfg", written.get(FILE_KEY));
    }

    @Test
    public void writesEachKeyOfACompleteUpdate() throws IOException {
        store();

        SaveResult result = service.save(SettingsUpdate.builder()
                .enabled(false).maxFileSizeMb(10).retentionDays(90).maxTotalSizeMb(4096).queueSize(500)
                .clientIpHeader(" X-Forwarded-For ").trustedProxies(Arrays.asList(" 10.0.0.0/8 ", "", "::1"))
                .watchedRequests(Collections.singletonList("TOOLS_ACCESS:*:/modules/tools"))
                .logFailedLoginName(false).build());

        assertTrue(result.isSaved());
        assertEquals(Arrays.asList("enabled", "maxFileSizeMb", "retentionDays", "maxTotalSizeMb", "queueSize",
                "clientIpHeader", "trustedProxies", "watchedRequests", "logFailedLoginName"), result.getChangedKeys());
        Dictionary<String, Object> written = written();
        assertEquals("false", written.get("enabled"));
        assertEquals("10", written.get("maxFileSizeMb"));
        assertEquals("90", written.get("retentionDays"));
        assertEquals("4096", written.get("maxTotalSizeMb"));
        assertEquals("500", written.get("queueSize"));
        assertEquals("X-Forwarded-For", written.get("clientIpHeader"));
        assertEquals("10.0.0.0/8, ::1", written.get("trustedProxies"));
        assertEquals("TOOLS_ACCESS:*:/modules/tools", written.get("watchedRequests"));
        assertEquals("false", written.get("logFailedLoginName"));
    }

    @Test
    public void neverWritesTheFolderTheNameOrThePermissionsOfTheFile() throws IOException {
        store();

        service.save(SettingsUpdate.builder().enabled(false).build());

        Dictionary<String, Object> written = written();
        assertNull(written.get("directory"));
        assertNull(written.get("fileName"));
        assertNull(written.get("filePermissions"));
    }

    @Test
    public void writesAnEmptyValueToRecordNoRequest() throws IOException {
        store();

        SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(Collections.emptyList()).build());

        assertEquals(Collections.singletonList("watchedRequests"), result.getChangedKeys());
        assertEquals("", written().get("watchedRequests"));
    }

    @Test
    public void writesNothingWhenNoValueChanges() throws IOException {
        store("maxFileSizeMb", "5", "trustedProxies", "10.0.0.0/8,::1");

        SaveResult result = service.save(SettingsUpdate.builder().maxFileSizeMb(5).enabled(true)
                .trustedProxies(Arrays.asList("10.0.0.0/8", "::1")).build());

        assertTrue(result.isSaved());
        assertTrue(result.getChangedKeys().isEmpty());
        verify(configuration, never()).update(any());
        assertTrue(log.events.isEmpty());
    }

    @Test
    public void writesAgainAValueWhoseStoredTextIsNotValid() throws IOException {
        store("maxFileSizeMb", "huge");

        SaveResult result = service.save(SettingsUpdate.builder().maxFileSizeMb(50).build());

        assertEquals(Collections.singletonList("maxFileSizeMb"), result.getChangedKeys());
        assertEquals("50", written().get("maxFileSizeMb"));
    }

    @Test
    public void refusesValuesThatAreNotValidAndWritesNothing() throws IOException {
        store();

        SaveResult result = service.save(SettingsUpdate.builder()
                .maxFileSizeMb(0).retentionDays(-1).maxTotalSizeMb(1_048_577).queueSize(0)
                .clientIpHeader("X Forwarded").trustedProxies(Arrays.asList("10.0.0.0/8", "proxy.local"))
                .watchedRequests(Arrays.asList("GOOD_ONE:POST:/y", "lower:POST:/x")).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("maxFileSizeMb", "retentionDays", "maxTotalSizeMb", "queueSize", "clientIpHeader",
                "trustedProxies", "watchedRequests"), keysOf(result));
        assertEquals("proxy.local", itemOf(result, "trustedProxies"));
        assertEquals("lower:POST:/x", itemOf(result, "watchedRequests"));
        assertNull(itemOf(result, "maxFileSizeMb"));
        verify(configuration, never()).update(any());
        assertTrue(log.events.isEmpty());
    }

    @Test
    public void namesEachEntryOfAListThatIsNotValid() {
        store();

        SaveResult result = service.save(SettingsUpdate.builder()
                .trustedProxies(Arrays.asList("proxy.local", "10.0.0.0/8", "10.0.0.0/99")).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("proxy.local", "10.0.0.0/99"), itemsOf(result, "trustedProxies"));
    }

    @Test
    public void refusesARuleWithACharacterThatTheConfigurationFileGivesAMeaningTo() throws IOException {
        store();

        // Felix replaces ${...} in a configuration file by a system property or an environment variable.
        for (String rule : Arrays.asList("ABC:GET:/x${env:HOME}", "ABC:GET:/x$a", "ABC:GET:/{x}", "ABC:GET:/x\\y",
                "ABC:G${a}:/x", "ABC:GET:/x y", "ABC:GET:/x#y", "ABC:GET:/x?a=b?c=d")) {
            SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(Collections.singletonList(rule)).build());

            assertFalse(rule, result.isSaved());
            assertEquals(rule, Collections.singletonList(rule), itemsOf(result, "watchedRequests"));
        }
        verify(configuration, never()).update(any());
    }

    @Test
    public void acceptsTheDefaultRulesAndTheUsualCharactersOfAPath() {
        store("watchedRequests", "");

        SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(Arrays.asList(
                "PROVISIONING_API_CALL:POST:/modules/api/provisioning",
                "GROOVY_CONSOLE_EXECUTION:*:/modules/tools/groovyConsole.jsp?runScript=true",
                "TOOLS_2:get:/modules/tools/a_b-c.d~e/%20x/")).build());

        assertTrue(result.isSaved());
        assertEquals(Collections.singletonList("watchedRequests"), result.getChangedKeys());
    }

    @Test
    public void refusesARuleThatTakesANameOfTheLogItself() {
        store();

        SaveResult result = service.save(SettingsUpdate.builder()
                .watchedRequests(Arrays.asList("AUDIT_LOG_STOPPED:GET:/x", "AUDIT_X:GET:/y", "AUDITOR_PAGE:GET:/z")).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("AUDIT_LOG_STOPPED:GET:/x", "AUDIT_X:GET:/y"), itemsOf(result, "watchedRequests"));
    }

    @Test
    public void refusesARuleWhoseConditionNamesASecret() {
        store();
        // The value of a condition goes to the log with the rule, when the rule changes.
        String rule = "TOOL_CALL:GET:/x?" + "token" + "=abc123";

        SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(Collections.singletonList(rule)).build());

        assertFalse(result.isSaved());
        assertEquals(Collections.singletonList(rule), itemsOf(result, "watchedRequests"));
    }

    @Test
    public void refusesAProxyRangeThatHoldsNearlyEveryAddress() {
        store();

        SaveResult result = service.save(SettingsUpdate.builder().trustedProxies(
                Arrays.asList("0.0.0.0/0", "10.0.0.0/7", "10.0.0.0/8", "::/0", "2001:db8::/15", "2001:db8::/16", "::1")).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("0.0.0.0/0", "10.0.0.0/7", "::/0", "2001:db8::/15"), itemsOf(result, "trustedProxies"));
    }

    @Test
    public void refusesAListThatAnEventCannotHoldWhole() {
        store();
        // The event of a save gives the old and the new list: a list that the event cuts could hide an entry.
        List<String> rules = new ArrayList<>();
        StringBuilder path = new StringBuilder("/");
        while (path.length() < 480) {
            path.append('a');
        }
        for (int i = 0; i < 5; i++) {
            rules.add("LONG_" + i + ":GET:" + path);
        }

        SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(rules).build());

        assertFalse(result.isSaved());
        assertEquals(Collections.singletonList("watchedRequests"), keysOf(result));
        assertNull(itemOf(result, "watchedRequests"));
        assertTrue(SettingsUpdate.MAX_ITEMS <= FieldCleaner.MAX_LIST_ITEMS);
        assertTrue(SettingsUpdate.MAX_LIST_LENGTH <= FieldCleaner.MAX_LIST_LENGTH);
        assertTrue(SettingsUpdate.MAX_ITEM_LENGTH <= FieldCleaner.MAX_VALUE_LENGTH);
    }

    @Test
    public void refusesATotalSizeThatIsBelowTheSizeOfOneFile() {
        store("maxFileSizeMb", "50", "maxTotalSizeMb", "2048");

        // With such limits, the module would delete each file as soon as it leaves it.
        SaveResult lowTotal = service.save(SettingsUpdate.builder().maxTotalSizeMb(10).build());
        SaveResult largeFile = service.save(SettingsUpdate.builder().maxFileSizeMb(5000).build());
        SaveResult both = service.save(SettingsUpdate.builder().maxFileSizeMb(1).maxTotalSizeMb(0).build());

        assertFalse(lowTotal.isSaved());
        assertEquals(Collections.singletonList("maxTotalSizeMb"), keysOf(lowTotal));
        assertFalse(largeFile.isSaved());
        assertEquals(Collections.singletonList("maxTotalSizeMb"), keysOf(largeFile));
        assertTrue(both.isSaved());
        assertEquals(Arrays.asList("maxFileSizeMb", "maxTotalSizeMb"), both.getChangedKeys());
    }

    @Test
    public void savesAnotherKeyWhenTheStoredSizesAreAlreadyBelowTheRule() throws IOException {
        store("maxFileSizeMb", "50", "maxTotalSizeMb", "10");

        SaveResult result = service.save(SettingsUpdate.builder().retentionDays(30).build());

        assertTrue(result.isSaved());
        assertEquals("30", written().get("retentionDays"));
    }

    @Test
    public void refusesAnEntryThatHoldsASeparatorOrACharacterThatIsNotPrintable() throws IOException {
        store();

        SaveResult result = service.save(SettingsUpdate.builder()
                .trustedProxies(Collections.singletonList("10.0.0.1,10.0.0.2"))
                .watchedRequests(Collections.singletonList("GOOD_ONE:POST:/a\nb")).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("trustedProxies", "watchedRequests"), keysOf(result));
        verify(configuration, never()).update(any());
    }

    @Test
    public void refusesAListThatIsTooLongOrAnEntryThatIsTooLong() {
        store();
        List<String> many = new ArrayList<>();
        for (int i = 0; i <= SettingsUpdate.MAX_ITEMS; i++) {
            many.add("10.0.0." + (i % 250));
        }
        StringBuilder path = new StringBuilder("LONG_ONE:GET:/");
        while (path.length() <= SettingsUpdate.MAX_ITEM_LENGTH) {
            path.append('a');
        }

        SaveResult result = service.save(SettingsUpdate.builder().trustedProxies(many)
                .watchedRequests(Collections.singletonList(path.toString())).build());

        assertFalse(result.isSaved());
        assertEquals(Arrays.asList("trustedProxies", "watchedRequests"), keysOf(result));
        assertNull(itemOf(result, "trustedProxies"));
    }

    @Test
    public void recordsTheChangeBeforeItWritesIt() throws IOException {
        store("retentionDays", "365", "trustedProxies", "10.0.0.0/8");
        List<String> order = new ArrayList<>();
        log.onEvent = () -> order.add("event");
        org.mockito.Mockito.doAnswer(invocation -> order.add("update")).when(configuration).update(any());

        service.save(SettingsUpdate.builder().retentionDays(1).enabled(false)
                .trustedProxies(Arrays.asList("10.0.0.0/8", "192.168.0.0/16")).build());

        assertEquals(Arrays.asList("event", "update"), order);
        SecurityEvent event = log.events.get(0);
        assertEquals("AUDIT_LOG_SETTINGS_SAVED", event.getEventType());
        assertEquals("audit-log", event.getCategory());
        assertEquals("security-event-log", event.getSource());
        assertEquals(Outcome.SUCCESS, event.getOutcome());
        assertEquals(Settings.PID, event.getTarget());
        assertEquals(Arrays.asList("enabled", "retentionDays", "trustedProxies"), event.getDetailLists().get("changedKeys"));
        assertEquals("true", event.getDetail().get("old.enabled"));
        assertEquals("false", event.getDetail().get("new.enabled"));
        assertEquals("365", event.getDetail().get("old.retentionDays"));
        assertEquals("1", event.getDetail().get("new.retentionDays"));
        assertEquals(Collections.singletonList("10.0.0.0/8"), event.getDetailLists().get("old.trustedProxies"));
        assertEquals(Arrays.asList("10.0.0.0/8", "192.168.0.0/16"), event.getDetailLists().get("new.trustedProxies"));
    }

    @Test
    public void givesTheRulesInTheLineWithoutTheValuesOfTheirConditions() {
        store("watchedRequests", "PAGE_CALL:GET:/a?ref=one, TOOL_CALL:*:/b");

        service.save(SettingsUpdate.builder()
                .watchedRequests(Arrays.asList("PAGE_CALL:GET:/a?ref=two", "TOOL_CALL:*:/b", "NEW_CALL:GET:/c?x=y")).build());

        SecurityEvent event = log.events.get(0);
        assertEquals(Arrays.asList("PAGE_CALL:GET:/a?ref", "TOOL_CALL:*:/b"), event.getDetailLists().get("old.watchedRequests"));
        assertEquals(Arrays.asList("PAGE_CALL:GET:/a?ref", "TOOL_CALL:*:/b", "NEW_CALL:GET:/c?x"),
                event.getDetailLists().get("new.watchedRequests"));
        // The two lists show the first rule in the same way: this field tells that its value changed.
        assertEquals(Collections.singletonList("PAGE_CALL:GET:/a?ref"), event.getDetailLists().get("changedConditions"));
    }

    @Test
    public void namesAChangedConditionAlsoWhenTheRuleIsThereTwice() {
        store("watchedRequests", "PAGE_CALL:GET:/a?ref=one, PAGE_CALL:GET:/a?ref=two");

        service.save(SettingsUpdate.builder()
                .watchedRequests(Arrays.asList("PAGE_CALL:GET:/a?ref=two", "PAGE_CALL:GET:/a?ref=two")).build());

        assertEquals(Collections.singletonList("PAGE_CALL:GET:/a?ref"), log.events.get(0).getDetailLists().get("changedConditions"));
    }

    @Test
    public void namesTheKeysWhoseStoredValueWasNotValid() {
        store("watchedRequests", "LOGIN_SUCCESS:GET:/a, TOOL_CALL:GET:/b");

        service.save(SettingsUpdate.builder().watchedRequests(Collections.singletonList("TOOL_CALL:GET:/b2")).build());

        assertEquals(Collections.singletonList("watchedRequests"), log.events.get(0).getDetailLists().get("invalidKeys"));
    }

    @Test
    public void namesNoChangedConditionWhenEachValueStays() {
        store("watchedRequests", "PAGE_CALL:GET:/a?ref=one, TOOL_CALL:*:/b");

        service.save(SettingsUpdate.builder().watchedRequests(Collections.singletonList("PAGE_CALL:GET:/a?ref=one")).build());

        assertFalse(log.events.get(0).getDetailLists().containsKey("changedConditions"));
    }

    @Test
    public void writesAnEmptyListForAListThatASaveEmptiesOrFills() {
        store("trustedProxies", "10.0.0.0/8", "watchedRequests", "");

        service.save(SettingsUpdate.builder().trustedProxies(Collections.emptyList())
                .watchedRequests(Collections.singletonList("TOOL_CALL:GET:/x")).build());

        SecurityEvent event = log.events.get(0);
        assertEquals(Collections.singletonList("10.0.0.0/8"), event.getDetailLists().get("old.trustedProxies"));
        assertEquals(Collections.emptyList(), event.getDetailLists().get("new.trustedProxies"));
        assertEquals(Collections.emptyList(), event.getDetailLists().get("old.watchedRequests"));
        assertEquals(Collections.singletonList("TOOL_CALL:GET:/x"), event.getDetailLists().get("new.watchedRequests"));
    }

    @Test
    public void keepsTheChangeThatSomeoneElseMakesDuringTheSave() throws IOException {
        store("queueSize", "100", "retentionDays", "10");
        java.util.concurrent.atomic.AtomicLong changes = new java.util.concurrent.atomic.AtomicLong();
        when(configuration.getChangeCount()).thenAnswer(invocation -> {
            if (changes.incrementAndGet() == 2) {
                // Between the read and the write, the file of the configuration changes.
                store("queueSize", "100", "retentionDays", "365");
            }
            return changes.get() < 2 ? 1L : 2L;
        });

        SaveResult result = service.save(SettingsUpdate.builder().queueSize(200).build());

        assertTrue(result.isSaved());
        assertEquals("200", written().get("queueSize"));
        assertEquals("365", written().get("retentionDays"));
        assertEquals(1, log.events.size());
    }

    @Test
    public void refusesASaveWhenTheConfigurationNeverStopsToChange() throws IOException {
        store("queueSize", "100");
        java.util.concurrent.atomic.AtomicLong changes = new java.util.concurrent.atomic.AtomicLong();
        when(configuration.getChangeCount()).thenAnswer(invocation -> changes.incrementAndGet());

        assertFalse(service.save(SettingsUpdate.builder().queueSize(200).build()).isSaved());
        verify(configuration, never()).update(any());
        assertTrue(log.events.isEmpty());
    }

    @Test
    public void refusesARuleThatTakesTheTypeOfAnEventOfTheModuleOrABrokenEscape() {
        store();
        java.util.List<String> refused = Arrays.asList("LOGIN_SUCCESS:GET:/x", "USER_PASSWORD_CHANGED:GET:/x", "PAGE_CALL:GET:/x%zz",
                "PAGE_CALL:GET:/x%2");

        SaveResult result = service.save(SettingsUpdate.builder().watchedRequests(refused).build());

        assertEquals(refused, itemsOf(result, "watchedRequests"));
    }

    @Test
    public void reportsAWriteThatFails() throws IOException {
        store();
        doThrow(new IOException("disk")).when(configuration).update(any());

        SaveResult result = service.save(SettingsUpdate.builder().queueSize(200).build());

        assertFalse(result.isSaved());
        assertTrue(result.getErrors().isEmpty());
        assertTrue(result.getChangedKeys().isEmpty());
        assertEquals(2, log.events.size());
        SecurityEvent failure = log.events.get(1);
        assertEquals("AUDIT_LOG_SETTINGS_SAVED", failure.getEventType());
        assertEquals(Outcome.FAILURE, failure.getOutcome());
        assertEquals(Collections.singletonList("queueSize"), failure.getDetailLists().get("changedKeys"));
    }

    @Test
    public void reportsAConfigurationThatCannotBeRead() throws IOException {
        when(configurationAdmin.getConfiguration(Settings.PID, "?")).thenThrow(new IOException("store"));

        assertFalse(service.save(SettingsUpdate.builder().queueSize(200).build()).isSaved());
        try {
            service.read();
            fail("The read must not give default values for settings that it cannot read");
        } catch (IllegalStateException expected) {
            // the caller reports the failure
        }
    }

    @Test
    public void savesAlsoWhenTheEventCannotBeRecorded() throws IOException {
        store();
        log.onEvent = () -> {
            throw new IllegalStateException("log");
        };

        SaveResult result = service.save(SettingsUpdate.builder().queueSize(200).build());

        assertTrue(result.isSaved());
        assertEquals("200", written().get("queueSize"));
        assertEquals(1, log.losses);
    }

    @Test
    public void savesAlsoWhenAClassOfTheLogIsMissing() throws IOException {
        store();
        log.onEvent = () -> {
            throw new NoClassDefFoundError("test");
        };

        assertTrue(service.save(SettingsUpdate.builder().queueSize(200).build()).isSaved());
        assertEquals("200", written().get("queueSize"));
        assertEquals(1, log.losses);
    }

    private static List<String> keysOf(SaveResult result) {
        List<String> keys = new ArrayList<>();
        for (SettingsError error : result.getErrors()) {
            keys.add(error.getKey());
        }
        return keys;
    }

    private static List<String> itemsOf(SaveResult result, String key) {
        List<String> items = new ArrayList<>();
        for (SettingsError error : result.getErrors()) {
            if (error.getKey().equals(key)) {
                items.add(error.getItem());
            }
        }
        return items;
    }

    private static String itemOf(SaveResult result, String key) {
        for (SettingsError error : result.getErrors()) {
            if (error.getKey().equals(key)) {
                return error.getItem();
            }
        }
        throw new AssertionError("No error for " + key);
    }

    /** A log that keeps the events that it receives. */
    private static final class RecordingLog implements SecurityEventLog {

        private final List<SecurityEvent> events = new ArrayList<>();
        private Runnable onEvent = () -> { };
        private int losses;

        @Override
        public void recordEvent(SecurityEvent event) {
            onEvent.run();
            events.add(event);
        }

        @Override
        public void recordLoss() {
            losses++;
        }

        @Override
        public Settings settings() {
            return Settings.parse(null);
        }
    }
}
