package org.jahia.community.securityeventlog.json;

import java.util.Locale;
import java.util.Set;

/**
 * The rules for a value before it goes in a log line: a length limit that always shows what it cut,
 * and the names of fields that may hold a secret.
 */
public final class FieldCleaner {

    /** The longest value of a field. A longer value is cut and ends with the marker "(+N)". */
    public static final int MAX_VALUE_LENGTH = 512;
    /** The longest name of a detail field. */
    public static final int MAX_KEY_LENGTH = 64;

    /** A field whose name contains one of these words may hold a secret. */
    private static final String[] SECRET_PARTS = {
        "password", "passwd", "passphrase", "pwd", "secret", "credential", "authorization", "bearer", "jwt",
        "cookie", "jsessionid", "sessionid", "apikey", "accesskey", "privatekey", "digest", "token"
    };
    /** Short words that mean a secret only when they are the whole name. */
    private static final Set<String> SECRET_NAMES = Set.of("pass", "sid", "session", "auth", "key");
    /** Names that contain a word of {@link #SECRET_PARTS} and never hold a secret. */
    private static final Set<String> SAFE_NAMES = Set.of("tokenname");

    private FieldCleaner() {
        // static helpers only
    }

    /**
     * @param value a value, possibly null
     * @return the value, cut at {@link #MAX_VALUE_LENGTH} with the marker "(+N)" for the N characters
     *         that it leaves out; null for null
     */
    public static String limit(String value) {
        return limit(value, MAX_VALUE_LENGTH);
    }

    /**
     * @param value     a value, possibly null
     * @param maxLength the longest value to keep
     * @return the value, cut at maxLength with the marker "(+N)" for the N characters that it leaves
     *         out; null for null
     */
    public static String limit(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        int end = maxLength;
        // Never cut between the two halves of a character outside the basic plane.
        if (Character.isHighSurrogate(value.charAt(end - 1))) {
            end--;
        }
        return value.substring(0, end) + "(+" + (value.length() - end) + ")";
    }

    /**
     * @param key the name of a detail field
     * @return true when the name says that the value may be a secret, so the field must not be written
     */
    public static boolean isSecretKey(String key) {
        String name = key.toLowerCase(Locale.ROOT).replace("_", "").replace("-", "").replace(".", "");
        if (SAFE_NAMES.contains(name)) {
            return false;
        }
        if (SECRET_NAMES.contains(name)) {
            return true;
        }
        for (String part : SECRET_PARTS) {
            if (name.contains(part)) {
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
