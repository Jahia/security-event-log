package org.jahia.community.securityeventlog.json;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.junit.Test;

import java.time.Instant;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class JsonTest {

    private static String encode(String value) {
        StringBuilder out = new StringBuilder();
        JsonEncoder.appendString(out, value);
        return out.toString();
    }

    @Test
    public void escapesQuotesAndBackslashes() {
        assertEquals("\"a\\\"b\\\\c\"", encode("a\"b\\c"));
    }

    @Test
    public void escapesLineBreaksSoThatAValueCannotStartASecondLine() {
        String encoded = encode("bob\n{\"eventType\":\"FAKE\"}\r");

        assertFalse(encoded.contains("\n"));
        assertFalse(encoded.contains("\r"));
        assertTrue(encoded.startsWith("\"bob\\u000a{"));
    }

    @Test
    public void writesEveryCharacterOutsideAsciiAsAnEscape() {
        assertEquals("\"\\u00e9\\u2028\\ud83d\\ude00\\u007f\"", encode("\u00e9\u2028\ud83d\ude00\u007f"));
    }

    @Test
    public void cutsALongValueAndSaysHowMuchItLeftOut() {
        String value = "x".repeat(FieldCleaner.MAX_VALUE_LENGTH + 30);

        String limited = FieldCleaner.limit(value);

        assertEquals(FieldCleaner.MAX_VALUE_LENGTH + "(+30)".length(), limited.length());
        assertTrue(limited.endsWith("(+30)"));
    }

    @Test
    public void neverCutsACharacterInTwo() {
        String value = "x".repeat(FieldCleaner.MAX_VALUE_LENGTH - 1) + "\ud83d\ude00" + "tail";

        String limited = FieldCleaner.limit(value);

        assertTrue(limited.endsWith("x(+6)"));
    }

    @Test
    public void keepsAShortValueAndANullValue() {
        assertEquals("short", FieldCleaner.limit("short"));
        assertNull(FieldCleaner.limit(null));
    }

    @Test
    public void refusesTheNamesOfFieldsThatMayHoldASecret() {
        for (String key : new String[] {"password", "newPassword", "api_key", "Authorization", "sessionId", "JSESSIONID",
            "token", "accessToken", "client-secret", "cookie", "digest"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void acceptsTheNamesOfFieldsThatHoldNoSecret() {
        for (String key : new String[] {"sessionRef", "tokenName", "count", "reason", "node", "properties"}) {
            assertFalse(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void findsASecretNameWhereverTheWordIs() {
        for (String key : new String[] {"tokenValue", "accessTokenValue", "tokens", "pwd", "userPwd", "passphrase", "jwt",
            "bearerValue", "accessKey", "pass", "sid", "session", "auth", "key"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
        for (String key : new String[] {"token_name", "passed", "author", "keyboard", "sessionCount", "side"}) {
            assertFalse(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void cutsAValueAtTheLengthThatTheCallerGives() {
        assertEquals("abc(+3)", FieldCleaner.limit("abcdef", 3));
        assertEquals("abc", FieldCleaner.limit("abc", 3));
    }

    @Test
    public void acceptsOnlySimpleNamesForADetailField() {
        assertTrue(FieldCleaner.isValidKey("member.name-1_a"));
        assertFalse(FieldCleaner.isValidKey("a b"));
        assertFalse(FieldCleaner.isValidKey("a\"b"));
        assertFalse(FieldCleaner.isValidKey(""));
        assertFalse(FieldCleaner.isValidKey(null));
        assertFalse(FieldCleaner.isValidKey("k".repeat(FieldCleaner.MAX_KEY_LENGTH + 1)));
    }

    @Test
    public void writesAnEventAsOneLineWithItsFieldsInAFixedOrder() {
        SecurityEvent event = SecurityEvent.builder("LOGIN_FAILURE", EventNames.CATEGORY_AUTHENTICATION, EventNames.SOURCE_VALVE)
                .timestamp(Instant.parse("2026-12-23T19:04:05.123Z"))
                .outcome(Outcome.FAILURE).target("bob").sourceIp("203.0.113.7").context("request")
                .reason("bad_password").detail("method", "form").build();

        String line = EventJson.toLine(event, "id-1", "node-a");

        assertEquals("{\"timestamp\":\"2026-12-23T19:04:05.123Z\",\"schemaVersion\":\"1.0\",\"eventId\":\"id-1\","
                + "\"eventType\":\"LOGIN_FAILURE\",\"category\":\"authentication\",\"outcome\":\"failure\","
                + "\"target\":\"bob\",\"sourceIp\":\"203.0.113.7\",\"node\":\"node-a\",\"source\":\"valve\","
                + "\"context\":\"request\",\"reason\":\"bad_password\",\"detail\":{\"method\":\"form\"}}", line);
    }

    @Test
    public void leavesOutTheFieldsThatAreNotKnown() {
        SecurityEvent event = SecurityEvent.builder("X_EVENT", "c", "s").timestamp(Instant.EPOCH).outcome(null).build();

        String line = EventJson.toLine(event, "id", null);

        assertEquals("{\"timestamp\":\"1970-01-01T00:00:00.000Z\",\"schemaVersion\":\"1.0\",\"eventId\":\"id\","
                + "\"eventType\":\"X_EVENT\",\"category\":\"c\",\"source\":\"s\"}", line);
    }

    @Test
    public void copiesAnEventWithAllItsValues() {
        SecurityEvent event = SecurityEvent.builder("E_TYPE", "c", "s").timestamp(Instant.EPOCH).actor("a")
                .effectiveUser("root").target("t").site("site").path("/p").sourceIp("::1").context("request")
                .reason("r").sessionRef("ref").detail("k", "v").detail("ignored", null).build();

        SecurityEvent copy = event.toBuilder().build();

        assertEquals(EventJson.toLine(event, "i", "n"), EventJson.toLine(copy, "i", "n"));
        assertEquals(1, copy.getDetail().size());
    }
}
