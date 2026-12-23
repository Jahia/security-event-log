package org.jahia.community.securityeventlog.json;

import java.util.Locale;

/**
 * The rules for a value before it goes in a log line: a length limit that always shows what it cut,
 * and the names of fields that may hold a secret.
 */
public final class FieldCleaner {

    /** The longest value of a field. A longer value is cut and ends with the marker "(+N)". */
    public static final int MAX_VALUE_LENGTH = 512;
    /** The longest name of a detail field. */
    public static final int MAX_KEY_LENGTH = 64;

    private static final String[] SECRET_PARTS = {
        "password", "passwd", "secret", "credential", "authorization", "cookie", "jsessionid",
        "sessionid", "apikey", "privatekey", "digest"
    };
    private static final String TOKEN = "token";

    private FieldCleaner() {
        // static helpers only
    }

    /**
     * @param value a value, possibly null
     * @return the value, cut at {@link #MAX_VALUE_LENGTH} with the marker "(+N)" for the N characters
     *         that it leaves out; null for null
     */
    public static String limit(String value) {
        if (value == null || value.length() <= MAX_VALUE_LENGTH) {
            return value;
        }
        int end = MAX_VALUE_LENGTH;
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
        for (String part : SECRET_PARTS) {
            if (name.contains(part)) {
                return true;
            }
        }
        return name.equals(TOKEN) || name.endsWith(TOKEN);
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
