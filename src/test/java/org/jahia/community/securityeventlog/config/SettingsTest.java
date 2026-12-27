package org.jahia.community.securityeventlog.config;

import org.junit.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class SettingsTest {

    private static Settings parse(String... keysAndValues) {
        Map<String, Object> properties = new HashMap<>();
        for (int i = 0; i < keysAndValues.length; i += 2) {
            properties.put(keysAndValues[i], keysAndValues[i + 1]);
        }
        return Settings.parse(properties);
    }

    @Test
    public void usesTheDefaultsWhenTheConfigurationIsEmpty() {
        Settings settings = Settings.parse(null);

        assertTrue(settings.isEnabled());
        assertEquals("", settings.getDirectory());
        assertEquals("security-events.log", settings.getFileName());
        assertEquals(50L * 1024 * 1024, settings.getMaxFileSizeBytes());
        assertEquals(0, settings.getRetentionDays());
        assertEquals(10_000, settings.getQueueSize());
        assertEquals("", settings.getClientIpHeader());
        assertTrue(settings.getTrustedProxies().isEmpty());
        assertEquals(2, settings.getWatchedRequests().size());
        assertTrue(settings.isLogFailedLoginName());
        assertTrue(settings.getWarnings().isEmpty());
    }

    @Test
    public void readsEveryKey() {
        Settings settings = parse("enabled", "false", "directory", " /var/log/audit ", "fileName", "sec.json",
                "maxFileSizeMb", "5", "retentionDays", "30", "queueSize", "100", "clientIpHeader", "X-Forwarded-For",
                "trustedProxies", "10.0.0.0/8, ::1", "watchedRequests", "TOOLS_ACCESS:*:/modules/tools",
                "logFailedLoginName", "FALSE");

        assertFalse(settings.isEnabled());
        assertEquals("/var/log/audit", settings.getDirectory());
        assertEquals("sec.json", settings.getFileName());
        assertEquals(5L * 1024 * 1024, settings.getMaxFileSizeBytes());
        assertEquals(30, settings.getRetentionDays());
        assertEquals(100, settings.getQueueSize());
        assertEquals("X-Forwarded-For", settings.getClientIpHeader());
        assertEquals(2, settings.getTrustedProxies().size());
        assertEquals("TOOLS_ACCESS:*:/modules/tools", settings.getWatchedRequests().get(0).toString());
        assertFalse(settings.isLogFailedLoginName());
        assertTrue(settings.getWarnings().isEmpty());
    }

    @Test
    public void replacesAValueThatIsNotValidByItsDefaultAndNamesTheKey() {
        Settings settings = parse("enabled", "yes", "fileName", "../../etc/passwd", "maxFileSizeMb", "0",
                "queueSize", "many", "clientIpHeader", "X Forwarded", "trustedProxies", "10.0.0.0/8, proxy.local",
                "watchedRequests", "lower:POST:/x, GOOD_ONE:POST:/y");

        assertTrue(settings.isEnabled());
        assertEquals("security-events.log", settings.getFileName());
        assertEquals(50L * 1024 * 1024, settings.getMaxFileSizeBytes());
        assertEquals(10_000, settings.getQueueSize());
        assertEquals("", settings.getClientIpHeader());
        assertEquals(1, settings.getTrustedProxies().size());
        assertEquals(1, settings.getWatchedRequests().size());
        assertEquals(7, settings.getWarnings().size());
        for (String warning : settings.getWarnings()) {
            assertFalse("A warning must not repeat a value", warning.contains("passwd") || warning.contains("proxy.local"));
        }
    }

    @Test
    public void namesEachKeyWhoseValueIsNotValid() {
        Settings settings = parse("enabled", "yes", "maxFileSizeMb", "0", "retentionDays", "-1", "maxTotalSizeMb", "x",
                "queueSize", "many", "clientIpHeader", "X Forwarded", "trustedProxies", "10.0.0.0/8, proxy.local",
                "watchedRequests", "lower:POST:/x, GOOD_ONE:POST:/y", "logFailedLoginName", "maybe",
                "fileName", "../x", "filePermissions", "rwxrwxrwx");

        assertEquals(new java.util.TreeSet<>(java.util.Arrays.asList("clientIpHeader", "enabled", "fileName",
                "filePermissions", "logFailedLoginName", "maxFileSizeMb", "maxTotalSizeMb", "queueSize", "retentionDays",
                "trustedProxies", "watchedRequests")), new java.util.TreeSet<>(settings.getInvalidKeys()));
    }

    @Test
    public void namesNoKeyWhenEveryValueIsValid() {
        assertTrue(Settings.parse(null).getInvalidKeys().isEmpty());
        assertTrue(parse("trustedProxies", "10.0.0.0/8", "watchedRequests", "").getInvalidKeys().isEmpty());
    }

    @Test
    public void givesTheSizesInMegabytesAndTheListsAsTexts() {
        Settings settings = parse("maxFileSizeMb", "5", "maxTotalSizeMb", "0", "trustedProxies", "10.0.0.0/8, ::1",
                "watchedRequests", "TOOLS_ACCESS:*:/modules/tools");

        assertEquals(5, settings.getMaxFileSizeMb());
        assertEquals(0, settings.getMaxTotalSizeMb());
        assertEquals(java.util.Arrays.asList("10.0.0.0/8", "::1"), settings.getTrustedProxyTexts());
        assertEquals(java.util.Collections.singletonList("TOOLS_ACCESS:*:/modules/tools"), settings.getWatchedRequestTexts());
    }

    @Test
    public void givesTheLimitsOfEachNumber() {
        assertEquals(1, Settings.limitOf("maxFileSizeMb").getMin());
        assertEquals(10_240, Settings.limitOf("maxFileSizeMb").getMax());
        assertEquals(0, Settings.limitOf("retentionDays").getMin());
        assertEquals(36_500, Settings.limitOf("retentionDays").getMax());
        assertEquals(1_048_576, Settings.limitOf("maxTotalSizeMb").getMax());
        // A queue of a few events would lose the events of one busy second.
        assertEquals(100, Settings.limitOf("queueSize").getMin());
        assertEquals(1_000_000, Settings.limitOf("queueSize").getMax());
        assertEquals(Settings.parse(null).getQueueSize(), Settings.parse(java.util.Map.of("queueSize", "99")).getQueueSize());
        assertEquals(100, Settings.parse(java.util.Map.of("queueSize", "100")).getQueueSize());
        assertNull(Settings.limitOf("enabled"));
        assertEquals(4, Settings.limits().size());
    }

    @Test
    public void recordsNoRequestWhenTheKeyIsPresentAndEmpty() {
        assertTrue(parse("watchedRequests", "").getWatchedRequests().isEmpty());
    }

    @Test
    public void findsTheRuleOfAWatchedRequest() {
        Settings settings = Settings.parse(null);

        assertEquals("PROVISIONING_API_CALL", settings.findWatched("POST", "/modules/api/provisioning").getEventType());
        assertEquals("PROVISIONING_API_CALL", settings.findWatched("post", "/modules/api/provisioning/x").getEventType());
        assertEquals("GROOVY_CONSOLE_EXECUTION", settings.findWatched("POST", "/modules/tools/groovyConsole.jsp").getEventType());
        assertNull(settings.findWatched("GET", "/modules/api/provisioning"));
        assertNull(settings.findWatched("POST", "/modules/api/provisioningX"));
        assertNull(settings.findWatched("POST", null));
    }

    @Test
    public void refusesAWatchedRequestRuleThatIsNotComplete() {
        assertNull(WatchedRequest.parse(null));
        assertNull(WatchedRequest.parse("A_TYPE:POST"));
        assertNull(WatchedRequest.parse("A_TYPE::/x"));
        assertNull(WatchedRequest.parse("A_TYPE:POST:x"));
        assertNotNull(WatchedRequest.parse("A_TYPE:*:/x/"));
        assertTrue(WatchedRequest.parse("A_TYPE:*:/x/").matches("DELETE", "/x/y"));
    }

    @Test
    public void acceptsOnlyCapitalNamesAsEventTypes() {
        assertTrue(Settings.isEventType("SESSION_TERMINATED"));
        assertTrue(Settings.isEventType("MFA2_RESET"));
        assertFalse(Settings.isEventType("session"));
        assertFalse(Settings.isEventType("AB"));
        assertFalse(Settings.isEventType("A/B_C"));
        assertFalse(Settings.isEventType(null));
    }

    @Test
    public void limitsTheTotalSizeAndProtectsTheFilesByDefault() {
        Settings settings = Settings.parse(null);

        assertEquals(2048L * 1024 * 1024, settings.getMaxTotalSizeBytes());
        assertEquals("rw-------", settings.getFilePermissions());
    }

    @Test
    public void readsTheTotalSizeAndThePermissionsOfTheFiles() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("maxTotalSizeMb", "0");
        properties.put("filePermissions", "rw-r-----");

        Settings settings = Settings.parse(properties);

        assertEquals(0, settings.getMaxTotalSizeBytes());
        assertEquals("rw-r-----", settings.getFilePermissions());
        assertTrue(settings.getWarnings().isEmpty());
    }

    @Test
    public void refusesPermissionsThatLetAnotherUserWrite() {
        Map<String, Object> properties = new HashMap<>();
        properties.put("filePermissions", "rw-rw-rw-");

        Settings settings = Settings.parse(properties);

        assertEquals("rw-------", settings.getFilePermissions());
        assertEquals(1, settings.getWarnings().size());
    }

    @Test
    public void comparesTheDecodedPathOfARuleWithTheDecodedPathOfARequest() {
        WatchedRequest rule = WatchedRequest.parse("PAGE_CALL:GET:/caf%C3%A9/my%20page+1");

        // The container gives a decoded path.
        assertTrue(rule.matches("GET", "/caf\u00e9/my page+1"));
        assertTrue(rule.matches("GET", "/caf\u00e9/my page+1/below"));
        assertFalse(rule.matches("GET", "/caf%C3%A9/my%20page+1"));
        assertEquals("PAGE_CALL:GET:/caf%C3%A9/my%20page+1", rule.toString());
    }

    @Test
    public void refusesARuleWhosePathHasABrokenEscape() {
        for (String path : List.of("/x%", "/x%2", "/x%zz", "/x%+1", "/x%-1", "/x%C3")) {
            assertNull(path, WatchedRequest.parse("PAGE_CALL:GET:" + path));
        }
    }

    @Test
    public void refusesARuleWhosePathNoRequestCanHave() {
        // The container gives a path with no empty, "." or ".." part, and without its ";" parameters.
        for (String path : List.of("//x", "/a//b", "/./x", "/a/..", "/%2E%2E/x", "/a/%2e", "/x%00", "/x%0A", "/x%5C", "/x;y=1")) {
            assertNull(path, WatchedRequest.parse("PAGE_CALL:GET:" + path));
        }
        for (String path : List.of("/", "/a/", "/a/b.c", "/.well-known/x", "/a/...", "/x%3By")) {
            assertNotNull(path, WatchedRequest.parse("PAGE_CALL:GET:" + path));
        }
    }

    @Test
    public void refusesARuleThatTakesTheTypeOfAnEventOfTheModule() throws IOException {
        // Each type of the tables of the README, but the two types that the default rules give.
        String readme = Files.readString(Path.of("README.md"));
        String events = readme.substring(readme.indexOf("## The events"), readme.indexOf("## The data that the module never writes"));
        java.util.regex.Matcher type = java.util.regex.Pattern.compile("`([A-Z]+(?:_[A-Z]+)*)`").matcher(
                events.lines().filter(line -> line.startsWith("| `")).map(line -> line.split("\\|")[1]).collect(
                        java.util.stream.Collectors.joining("\n")));
        int types = 0;
        while (type.find()) {
            String name = type.group(1);
            boolean ofARule = Settings.DEFAULT_WATCHED_REQUESTS.contains(name + ":");
            assertEquals(name, ofARule, WatchedRequest.parse(name + ":GET:/x") != null);
            types++;
        }
        assertTrue("types: " + types, types > 30);
    }

    @Test
    public void namesTheKeyOfARuleThatTakesTheTypeOfAnEventOfTheModule() {
        Settings settings = Settings.parse(Map.of("watchedRequests", "LOGIN_SUCCESS:GET:/x, AUDIT_LOG_STOPPED:GET:/x, PAGE_CALL:GET:/x"));

        assertEquals(List.of("PAGE_CALL:GET:/x"), settings.getWatchedRequestTexts());
        assertTrue(settings.getInvalidKeys().contains("watchedRequests"));
    }

    @Test
    public void recordsOnlyTheRequestsWithTheParameterOfARule() {
        WatchedRequest rule = WatchedRequest.parse("RUN_SCRIPT:*:/tools/console.jsp?runScript=true");

        assertTrue(rule.matches("GET", "/tools/console.jsp"));
        assertTrue(rule.matchesParameter(name -> "runScript".equals(name) ? "true" : null));
        assertFalse(rule.matchesParameter(name -> "false"));
        assertFalse(rule.matchesParameter(name -> null));
        assertEquals("RUN_SCRIPT:*:/tools/console.jsp?runScript=true", rule.toString());
        assertTrue(WatchedRequest.parse("A_TYPE:POST:/x").matchesParameter(name -> null));
        assertNull(WatchedRequest.parse("A_TYPE:POST:/x?runScript"));
        assertNull(WatchedRequest.parse("A_TYPE:POST:/x?a=b&c=d"));
    }

    @Test
    public void watchesAScriptRunOfTheGroovyConsoleWithEveryMethodByDefault() {
        Settings settings = Settings.parse(null);
        String console = "/modules/tools/groovyConsole.jsp";

        assertNotNull(settings.findWatched("GET", console, name -> "true"));
        assertNotNull(settings.findWatched("POST", console, name -> "true"));
        assertNull(settings.findWatched("GET", console, name -> null));
        assertNotNull(settings.findWatched("GET", console));
    }

    @Test
    public void theReadmeAndTheDefaultFileGiveTheDefaultRulesOfTheCode() throws IOException {
        String readme = Files.readString(Path.of("README.md"));
        String defaultFile = Files.readString(Path.of("src/main/resources/META-INF/configurations", Settings.PID + ".cfg"));

        for (String rule : Settings.DEFAULT_WATCHED_REQUESTS.split(",")) {
            assertTrue(rule, readme.contains(rule));
            assertTrue(rule, defaultFile.contains(rule));
        }
    }
}
