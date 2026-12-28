package org.jahia.community.securityeventlog.json;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The rules for a value before it goes in a log line: a length limit, and the names of fields that
 * may hold a secret. A cut adds no text to the value: the line names the fields that it cut in a
 * field of its own, so no value can look like a value that the module cut.
 */
public final class FieldCleaner {

    /** The longest value of a field, and the longest item of a list. A longer value is cut. */
    public static final int MAX_VALUE_LENGTH = 512;
    /** The largest number of characters that the value of a field, or an item of a list, takes in the line with its escapes. */
    public static final int MAX_ESCAPED_LENGTH = 1024;
    /** The largest number of items that a line keeps of a list. */
    public static final int MAX_LIST_ITEMS = 64;
    /** The largest number of characters that the items of a list take together in a line, with their escapes. */
    public static final int MAX_LIST_LENGTH = 2048;
    /** The longest name of a detail field. */
    public static final int MAX_KEY_LENGTH = 64;

    /**
     * List 1. A field whose name contains one of these texts may hold a secret. The name is compared in
     * lower case and without its '_', '-' and '.' characters, so "recovery_code" contains "recoverycode".
     * Each text is long enough to be rare inside a harmless name.
     */
    static final Set<String> SECRET_PARTS = Set.of(
            // passwords and other things that a user knows
            "password", "passwd", "passphrase", "passcode", "passkey", "pwd", "pincode", "secret", "credential",
            "userpass", "newpass", "oldpass", "adminpass", "userpin",
            // codes that a user receives or keeps
            "recoverycode", "backupcode", "verificationcode", "securitycode", "onetimecode", "authcode",
            "otpcode", "userotp", "smsotp", "mfacode", "smscode", "logincode", "resetcode", "activationcode",
            "confirmationcode", "scratchcode",
            // what a request carries to prove who sends it
            "authorization", "authheader", "bearer", "jwt", "token", "cookie", "jsessionid", "sessionid", "sessid",
            "samlresponse", "assertion", "csrf", "xsrf", "signature", "digest",
            // keys
            "apikey", "accesskey", "privatekey", "signingkey", "encryptionkey", "masterkey", "sharedkey",
            "sessionkey", "sshkey", "hmackey", "clientkey", "aeskey", "authkey");
    /**
     * List 2. Short words that mean a secret when they are one word of the name, as in "otpCode",
     * "user_pin", "userPass" or "OTP". Inside a longer word they mean nothing: "notPublished" holds
     * "otp", "opinion" holds "pin", and "bypass" holds "pass".
     */
    static final Set<String> SECRET_WORDS = Set.of(
            "otp", "otps", "totp", "hotp", "pin", "nonce", "pass", "pw", "sid", "cvv");
    /** List 3. Words that mean a secret only when they are the whole name: "sessionRef" and "siteKey" hold none. */
    static final Set<String> SECRET_NAMES = Set.of(
            "session", "auth", "key");
    /** Where a name is cut in words: at each character that is not a letter, and where the case changes. */
    private static final Pattern WORD_BOUNDARY = Pattern.compile("[^A-Za-z]+|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])");
    /** Names that contain a text of {@link #SECRET_PARTS} and never hold a secret. */
    private static final Set<String> SAFE_NAMES = Set.of("tokenname");

    private FieldCleaner() {
        // static helpers only
    }

    /**
     * @param value     a value, possibly null
     * @param maxLength the longest value to keep
     * @return the value when it is not longer than maxLength, else its start, with no text added;
     *         null for null. The caller compares the two lengths to know that the value was cut.
     */
    public static String cut(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return start(value, maxLength);
    }

    /**
     * @param value a value, never null
     * @return the value when a line can hold it whole, else its start. A line holds a value of
     *         {@link #MAX_VALUE_LENGTH} characters at most, which takes {@link #MAX_ESCAPED_LENGTH}
     *         characters at most with its escapes.
     */
    public static String cutForLine(String value) {
        int length = Math.min(value.length(), MAX_VALUE_LENGTH);
        int escaped = 0;
        for (int i = 0; i < length; i++) {
            escaped += JsonEncoder.escapedLength(value.charAt(i));
            if (escaped > MAX_ESCAPED_LENGTH) {
                return start(value, i);
            }
        }
        return cut(value, MAX_VALUE_LENGTH);
    }

    /** Never cuts between the two halves of a character outside the basic plane. */
    private static String start(String value, int length) {
        boolean isInsideACharacter = length > 0 && Character.isHighSurrogate(value.charAt(length - 1));
        return value.substring(0, isInsideACharacter ? length - 1 : length);
    }

    /** @return the number of characters that a value takes in a line, with its escapes and without its quotes */
    public static int lengthInLine(String value) {
        return value.chars().map(c -> JsonEncoder.escapedLength((char) c)).sum();
    }

    /**
     * The rule: a name is cut in words at each character that is not a letter and where the case
     * changes. The name is the name of a secret when it contains a text of {@link #SECRET_PARTS}, when
     * one of its words or the whole name is in {@link #SECRET_WORDS}, or when the whole name is in
     * {@link #SECRET_NAMES}.
     *
     * @param key the name of a detail field
     * @return true when the name says that the value may be a secret, so the field must not be written
     */
    public static boolean isSecretKey(String key) {
        String name = key.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "").replace(".", "");
        if (SAFE_NAMES.contains(name)) {
            return false;
        }
        if (SECRET_NAMES.contains(name) || SECRET_WORDS.contains(name)) {
            return true;
        }
        return SECRET_PARTS.stream().anyMatch(name::contains) || hasSecretWord(key);
    }

    private static boolean hasSecretWord(String key) {
        for (String word : WORD_BOUNDARY.split(key)) {
            if (SECRET_WORDS.contains(word.toLowerCase(Locale.ROOT))) {
                return true;
            }
        }
        return false;
    }

    /**
     * @param key the name of a detail field, possibly null
     * @return true when the name can be a field of a log line: 1 to {@link #MAX_KEY_LENGTH} characters,
     *         letters, digits, '_', '-' and '.' only
     */
    public static boolean isValidKey(String key) {
        if (key == null || key.isEmpty() || key.length() > MAX_KEY_LENGTH) {
            return false;
        }
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            boolean allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
                    || c == '_' || c == '-' || c == '.';
            if (!allowed) {
                return false;
            }
        }
        return true;
    }
}
