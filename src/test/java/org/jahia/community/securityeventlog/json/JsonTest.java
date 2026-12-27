package org.jahia.community.securityeventlog.json;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.junit.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public class JsonTest {

    /** The names that the first security review found in a log line, each with its value. */
    private static final String[] LEAKED_IN_REVIEW_1 = {"samlResponse", "signature", "otpCode", "csrf", "otp", "encryptionKey",
        "nonce", "verificationCode", "authHeader", "pin", "recoveryCode", "signingKey", "totpCode", "passcode"};
    /** The names that the second security review found in a log line, each with its value. */
    private static final String[] LEAKED_IN_REVIEW_2 = {"userPass", "newPass", "oldPass", "user_pass", "adminPass", "otpcode",
        "OTPcode", "userotp", "smsotp", "mfaCode", "smsCode", "loginCode", "resetCode", "activationCode", "scratchCode",
        "sessionKey", "sshKey", "hmacKey", "clientKey", "aesKey", "userSid", "sessid", "PHPSESSID", "OTPs", "otps", "userpin",
        "totpSeed", "recoveryCodes", "authKey"};
    /** Names of two words that are a text of the rule: the rule finds them also with no separator and in one case. */
    private static final String[] COMPOUND_SECRETS = {"userPass", "newPass", "oldPass", "adminPass", "userPin", "otpCode",
        "userOtp", "smsOtp", "mfaCode", "smsCode", "loginCode", "resetCode", "activationCode", "confirmationCode",
        "scratchCode", "sessionKey", "sshKey", "hmacKey", "clientKey", "aesKey", "authKey", "sessId"};
    /** Harmless names that the reviews and the events of the module itself require the rule to keep. */
    private static final String[] MUST_STAY_ALLOWED = {"statusCode", "errorCode", "countryCode", "siteKey", "factor", "bypass",
        "compass", "notPublished", "notPermitted", "tokenName", "provider", "version", "properties", "sessionRef",
        "sessionCount", "jcrSession", "keyId", "keyword", "keyboard", "monkey", "passed", "author", "side", "inside",
        "footprint", "opinion", "spinner", "pinned", "shipping", "nonCentral", "announce", "method", "status", "member",
        "memberName", "entry", "aceType", "principalType", "roles", "inherit", "locked", "via", "count", "reason", "node",
        "externalPermissions"};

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
    public void cutsALongValueAndAddsNoTextToIt() {
        String value = "x".repeat(FieldCleaner.MAX_VALUE_LENGTH + 30);

        String cut = FieldCleaner.cut(value, FieldCleaner.MAX_VALUE_LENGTH);

        assertEquals("x".repeat(FieldCleaner.MAX_VALUE_LENGTH), cut);
    }

    @Test
    public void neverCutsACharacterInTwo() {
        String value = "x".repeat(FieldCleaner.MAX_VALUE_LENGTH - 1) + "\ud83d\ude00" + "tail";

        String cut = FieldCleaner.cut(value, FieldCleaner.MAX_VALUE_LENGTH);

        assertEquals("x".repeat(FieldCleaner.MAX_VALUE_LENGTH - 1), cut);
    }

    @Test
    public void keepsAShortValueAndANullValue() {
        assertEquals("short", FieldCleaner.cut("short", FieldCleaner.MAX_VALUE_LENGTH));
        assertNull(FieldCleaner.cut(null, FieldCleaner.MAX_VALUE_LENGTH));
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
    public void refusesTheNamesOfOneTimeCodesRecoveryCodesAndKeysInEveryCase() {
        for (String key : new String[] {"passcode", "passkey", "otp", "otpCode", "totpCode", "hotp", "recoveryCode",
            "backupCode", "verificationCode", "securityCode", "oneTimeCode", "authCode", "pinCode", "signingKey",
            "encryptionKey", "masterKey", "sharedKey", "secretKey", "authHeader", "samlResponse", "assertion",
            "csrf", "xsrfValue", "signature", "pin", "userPin", "nonce", "clientNonce"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
            assertTrue(key, FieldCleaner.isSecretKey(snakeCase(key, '_')));
            assertTrue(key, FieldCleaner.isSecretKey(snakeCase(key, '-')));
            assertTrue(key, FieldCleaner.isSecretKey(snakeCase(key, '.')));
            assertTrue(key, FieldCleaner.isSecretKey(snakeCase(key, '_').toUpperCase(java.util.Locale.ROOT)));
        }
    }

    @Test
    public void findsAShortSecretWordOnlyWhenItIsAWholeWordOfTheName() {
        for (String key : new String[] {"OTP", "userOTP", "OTPValue", "otp2", "mfa.otp", "PIN", "pin_1", "NONCE"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
        // "notPublished" holds the letters of "otp", and "opinion" the letters of "pin".
        for (String key : new String[] {"notPublished", "notPermitted", "footprint", "opinion", "spinner", "pinned",
            "shipping", "nonCentral", "announce", "MYPIN"}) {
            assertFalse(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void refusesEveryNameThatASecurityReviewFoundInALogLine() {
        for (String key : LEAKED_IN_REVIEW_1) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
        for (String key : LEAKED_IN_REVIEW_2) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void refusesACompoundNameOfASecretInEveryCaseAndWithNoSeparator() {
        for (String key : COMPOUND_SECRETS) {
            for (String variant : variantsOf(key)) {
                assertTrue(variant, FieldCleaner.isSecretKey(variant));
            }
        }
    }

    @Test
    public void refusesAShortWordForAPasswordOrAnIdentifierOfSessionAsOneWordOfTheName() {
        for (String key : new String[] {"pass", "PASS", "userPass", "user_pass", "pass-1", "sid", "userSid", "user.sid",
            "SID", "otps", "OTPs", "userOtps", "pw", "userPw", "user_pw", "cvv", "cardCvv"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void keepsEveryNameThatMustStayAllowedInEveryCaseAndWithNoSeparator() {
        for (String key : MUST_STAY_ALLOWED) {
            for (String variant : variantsOf(key)) {
                assertFalse(variant, FieldCleaner.isSecretKey(variant));
            }
        }
    }

    @Test
    public void keepsANameThatMeansASecretOnlyInSomeModules() {
        // The README names them: a list of names is never complete, and the producer answers for its values.
        for (String key : new String[] {"code", "seed", "ticket", "resetLink", "licenseKey", "deviceKey"}) {
            assertFalse(key, FieldCleaner.isSecretKey(key));
        }
    }

    /** @return the name as it is, with '_', '-' and '.' between its words, in capital letters, and in small letters with no separator */
    private static String[] variantsOf(String camelCase) {
        return new String[] {camelCase, snakeCase(camelCase, '_'), snakeCase(camelCase, '-'), snakeCase(camelCase, '.'),
            snakeCase(camelCase, '_').toUpperCase(java.util.Locale.ROOT), camelCase.toLowerCase(java.util.Locale.ROOT)};
    }

    @Test
    public void acceptsTheHarmlessNamesThatLookLikeTheNameOfAKey() {
        for (String key : new String[] {"factor", "tokenName", "provider", "version", "properties", "keyword", "monkey",
            "siteKey", "keyId", "method", "status", "member", "memberName", "entry", "aceType", "principalType",
            "roles", "inherit", "locked", "via", "jcrSession", "count", "externalPermissions"}) {
            assertFalse(key, FieldCleaner.isSecretKey(key));
        }
    }

    @Test
    public void refusesAHarmlessNameThatHoldsALongSecretWord() {
        // The rule prefers to leave out a harmless field: the line names the field that it left out.
        for (String key : new String[] {"tokenizer", "signatureAlgorithm", "assertionCount", "secretary"}) {
            assertTrue(key, FieldCleaner.isSecretKey(key));
        }
    }

    private static String snakeCase(String camelCase, char separator) {
        return camelCase.replaceAll("([a-z])([A-Z])", "$1" + separator + "$2").toLowerCase(java.util.Locale.ROOT);
    }

    @Test
    public void replacesHalfOfACharacterThatHasNoOtherHalf() {
        assertEquals("\"a\\ufffdb\"", encode("a\ud800b"));
        assertEquals("\"a\\ufffdb\"", encode("a\udc00b"));
        assertEquals("\"\\ufffd\\ufffd\"", encode("\udc00\ud800"));
        assertEquals("\"\\ufffd\"", encode("\ud800"));
        assertEquals("\"\\ufffd\\ud83d\\ude00\\ufffd\"", encode("\ud83d\ud83d\ude00\ude00"));
    }

    @Test
    public void keepsTheTwoHalvesOfACharacterOutsideTheBasicPlane() {
        assertEquals("\"\\ud83d\\ude00\"", encode("\ud83d\ude00"));
    }

    /** @return the part of the README between two texts */
    private static String between(String readme, String start, String end) {
        int from = readme.indexOf(start) + start.length();
        return readme.substring(from, readme.indexOf(end, from));
    }

    private static Set<String> allMatches(String text, String regex) {
        Set<String> found = new TreeSet<>();
        Matcher matcher = Pattern.compile(regex).matcher(text);
        while (matcher.find()) {
            found.add(matcher.group(1));
        }
        return found;
    }

    @Test
    public void theReadmeListsEveryTextAndEveryWordOfTheRule() throws IOException {
        String readme = Files.readString(Path.of("README.md"));

        Set<String> texts = allMatches(between(readme, "List 1 contains texts:\n\n```text", "```"), "([a-z]+)");
        Set<String> words = allMatches(between(readme, "List 2 contains the words", "\n\n"), "`([a-z]+)`");
        Set<String> names = allMatches(between(readme, "List 3 contains the whole names", "\n\n"), "`([a-z]+)`");

        // The lists of the README are the lists of the code: no entry is missing, and none is added.
        assertEquals(new TreeSet<>(FieldCleaner.SECRET_PARTS), texts);
        assertEquals(new TreeSet<>(FieldCleaner.SECRET_WORDS), words);
        assertEquals(new TreeSet<>(FieldCleaner.SECRET_NAMES), names);
    }

    @Test
    public void cutsAValueAtTheLengthThatTheCallerGives() {
        assertEquals("abc", FieldCleaner.cut("abcdef", 3));
        assertEquals("abc", FieldCleaner.cut("abc", 3));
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

        assertEquals("{\"timestamp\":\"2026-12-23T19:04:05.123Z\",\"schemaVersion\":\"2.0\",\"eventId\":\"id-1\","
                + "\"eventType\":\"LOGIN_FAILURE\",\"category\":\"authentication\",\"outcome\":\"failure\","
                + "\"target\":\"bob\",\"sourceIp\":\"203.0.113.7\",\"node\":\"node-a\",\"source\":\"valve\","
                + "\"context\":\"request\",\"reason\":\"bad_password\",\"detail\":{\"method\":\"form\"}}", line);
    }

    @Test
    public void leavesOutTheFieldsThatAreNotKnown() {
        SecurityEvent event = SecurityEvent.builder("X_EVENT", "c", "s").timestamp(Instant.EPOCH).outcome(null).build();

        String line = EventJson.toLine(event, "id", null);

        assertEquals("{\"timestamp\":\"1970-01-01T00:00:00.000Z\",\"schemaVersion\":\"2.0\",\"eventId\":\"id\","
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

    private static SecurityEvent.Builder plainEvent() {
        return SecurityEvent.builder("X_EVENT", "c", "s").timestamp(Instant.EPOCH).outcome(null);
    }

    private static String lineAfterTheSource(SecurityEvent event) {
        String line = EventJson.toLine(event, "id", null);
        return line.substring(line.indexOf("\"source\":\"s\"") + "\"source\":\"s\"".length());
    }

    @Test
    public void namesTheFieldsThatItCutInAFieldOfTheLine() {
        SecurityEvent event = plainEvent().target("t".repeat(FieldCleaner.MAX_VALUE_LENGTH + 3))
                .detail("member", "m".repeat(FieldCleaner.MAX_VALUE_LENGTH + 1)).detail("method", "form").build();

        String line = EventJson.toLine(event, "id", null);

        assertTrue(line.contains("\"target\":\"" + "t".repeat(FieldCleaner.MAX_VALUE_LENGTH) + "\","));
        assertTrue(line.endsWith(",\"truncated\":[\"target\",\"detail.member\"]}"));
        assertFalse(line.contains("(+"));
    }

    @Test
    public void keepsAValueThatEndsWithTheMarkerOfTheFirstFormatAndNamesNoCutField() {
        SecurityEvent event = plainEvent().target("root(+3)").build();

        String line = EventJson.toLine(event, "id", null);

        assertTrue(line.contains("\"target\":\"root(+3)\",\"source\""));
        assertFalse(line.contains("truncated"));
    }

    @Test
    public void namesAFieldThatACollectorCutBeforeTheLine() {
        SecurityEvent event = plainEvent().target("short").truncated("target").build();

        assertTrue(EventJson.toLine(event, "id", null).endsWith(",\"truncated\":[\"target\"]}"));
    }

    @Test
    public void writesAListAsAnArraySoThatACommaInANameAddsNoName() {
        SecurityEvent event = plainEvent().detail("entry", "GRANT_u_bob")
                .detailList("roles", java.util.List.of("editor,owner", "reviewer")).build();

        assertEquals(",\"detail\":{\"entry\":\"GRANT_u_bob\",\"roles\":[\"editor,owner\",\"reviewer\"]}}",
                lineAfterTheSource(event));
    }

    @Test
    public void writesTheTextFieldsOfTheDetailBeforeItsLists() {
        SecurityEvent event = plainEvent().detailList("properties", java.util.List.of("a")).detail("k", "v").build();

        assertEquals(",\"detail\":{\"k\":\"v\",\"properties\":[\"a\"]}}", lineAfterTheSource(event));
    }

    @Test
    public void leavesOutAListWithNoItemAndANullList() {
        SecurityEvent event = plainEvent().detailList("roles", java.util.List.of()).detailList("properties", null).build();

        assertEquals("", lineAfterTheSource(event).replace("}", ""));
    }

    @Test
    public void cutsATextWhoseEscapesAreTooLongAndNamesTheField() {
        // One character of this alphabet takes six characters in the line.
        String line = EventJson.toLine(plainEvent().target("\u6f22".repeat(300)).build(), "id", null);

        assertTrue(line, line.contains("\"target\":\"" + "\\u6f22".repeat(FieldCleaner.MAX_ESCAPED_LENGTH / 6) + "\","));
        assertTrue(line, line.endsWith("\"truncated\":[\"target\"]}"));
    }

    @Test
    public void keepsATextWhoseEscapesFit() {
        String name = "\u00e9".repeat(FieldCleaner.MAX_ESCAPED_LENGTH / 6);

        String line = EventJson.toLine(plainEvent().target(name).build(), "id", null);

        assertFalse(line, line.contains("truncated"));
    }

    @Test
    public void neverCutsACharacterInHalfForTheLengthOfItsEscapes() {
        // Each of these characters takes twelve characters in the line, in two halves.
        String line = EventJson.toLine(plainEvent().target("ab" + "\ud83d\ude00".repeat(200)).build(), "id", null);

        assertTrue(line, line.contains("\"target\":\"ab" + "\\ud83d\\ude00".repeat((FieldCleaner.MAX_ESCAPED_LENGTH - 2) / 12) + "\","));
    }

    @Test
    public void countsTheEscapesOfAListInItsLimit() {
        List<String> names = java.util.Collections.nCopies(10, "\u6f22".repeat(100));

        String line = EventJson.toLine(plainEvent().detailList("roles", names).build(), "id", null);

        assertEquals(FieldCleaner.MAX_LIST_LENGTH / 600, line.split("\"(?:\\\\u6f22){100}\"", -1).length - 1);
        assertTrue(line, line.endsWith("\"truncated\":[\"detail.roles\"]}"));
    }

    @Test
    public void keepsTheLargestLineBelowTheLimitThatTheReadmeGives() throws IOException {
        String text = "\u6f22".repeat(FieldCleaner.MAX_VALUE_LENGTH);
        SecurityEvent.Builder event = SecurityEvent.builder(text, text, text).timestamp(Instant.EPOCH).outcome(Outcome.FAILURE)
                .actor(text).effectiveUser(text).target(text).site(text).path(text).sourceIp(text).context(text).reason(text)
                .sessionRef(text);
        // The event of another module has 20 detail fields at most, and a list takes more room than a text.
        for (int i = 0; i < 20; i++) {
            event.detailList("k".repeat(FieldCleaner.MAX_KEY_LENGTH - 2) + (10 + i),
                    java.util.Collections.nCopies(FieldCleaner.MAX_LIST_ITEMS, "\"".repeat(FieldCleaner.MAX_LIST_LENGTH / FieldCleaner.MAX_LIST_ITEMS / 2)));
        }

        int length = EventJson.toLine(event.build(), text, text).length();

        assertTrue("length: " + length, length > 50_000 && length < 64 * 1024);
        assertTrue(Files.readString(Path.of("README.md")).contains("A line is always shorter than 64 KiB"));
    }

    @Test
    public void writesAnEmptyArrayForAListThatMustShowThatItIsEmpty() {
        SecurityEvent event = SecurityEvent.builder("T", "c", "s").timestamp(Instant.EPOCH)
                .detailListOrEmpty("old", List.of()).detailListOrEmpty("new", List.of("a")).build();

        String line = EventJson.toLine(event, "id", null);

        assertTrue(line, line.endsWith("\"detail\":{\"old\":[],\"new\":[\"a\"]}}"));
    }

    @Test
    public void keepsOneValueForANameThatIsATextAndAList() {
        SecurityEvent list = plainEvent().detail("roles", "text").detailList("roles", java.util.List.of("a")).build();
        SecurityEvent text = plainEvent().detailList("roles", java.util.List.of("a")).detail("roles", "text").build();

        assertEquals(",\"detail\":{\"roles\":[\"a\"]}}", lineAfterTheSource(list));
        assertEquals(",\"detail\":{\"roles\":\"text\"}}", lineAfterTheSource(text));
    }

    @Test
    public void cutsAListThatHasTooManyItemsAndNamesIt() {
        java.util.List<String> names = new java.util.ArrayList<>();
        for (int i = 0; i < FieldCleaner.MAX_LIST_ITEMS + 5; i++) {
            names.add("n" + i);
        }
        SecurityEvent event = plainEvent().detailList("properties", names).build();

        String line = EventJson.toLine(event, "id", null);

        assertTrue(line.contains("\"n" + (FieldCleaner.MAX_LIST_ITEMS - 1) + "\"]"));
        assertFalse(line.contains("\"n" + FieldCleaner.MAX_LIST_ITEMS + "\""));
        assertTrue(line.endsWith(",\"truncated\":[\"detail.properties\"]}"));
    }

    @Test
    public void cutsAListWhoseItemsAreTooLongTogetherAndNamesIt() {
        String item = "i".repeat(FieldCleaner.MAX_VALUE_LENGTH);
        java.util.List<String> names = java.util.Collections.nCopies(FieldCleaner.MAX_LIST_LENGTH / FieldCleaner.MAX_VALUE_LENGTH + 1, item);
        SecurityEvent event = plainEvent().detailList("roles", names).build();

        String line = EventJson.toLine(event, "id", null);

        assertEquals(FieldCleaner.MAX_LIST_LENGTH / FieldCleaner.MAX_VALUE_LENGTH, line.split(item, -1).length - 1);
        assertTrue(line.endsWith(",\"truncated\":[\"detail.roles\"]}"));
    }

    @Test
    public void cutsALongItemOfAListAndNamesTheList() {
        SecurityEvent event = plainEvent().detailList("roles", java.util.List.of("r".repeat(FieldCleaner.MAX_VALUE_LENGTH + 9))).build();

        String line = EventJson.toLine(event, "id", null);

        assertTrue(line.contains("[\"" + "r".repeat(FieldCleaner.MAX_VALUE_LENGTH) + "\"]"));
        assertTrue(line.endsWith(",\"truncated\":[\"detail.roles\"]}"));
    }

    @Test
    public void copiesTheListsAndTheCutFieldsOfAnEvent() {
        SecurityEvent event = plainEvent().detailList("roles", java.util.List.of("a", "b")).truncated("target").build();

        SecurityEvent copy = event.toBuilder().build();

        assertEquals(EventJson.toLine(event, "i", "n"), EventJson.toLine(copy, "i", "n"));
        assertEquals(java.util.List.of("a", "b"), copy.getDetailLists().get("roles"));
        assertTrue(copy.getTruncated().contains("target"));
    }
}
