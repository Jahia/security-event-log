package org.jahia.community.securityeventlog.json;

/**
 * Writes text as a JSON string that holds printable ASCII only. Every other character becomes a
 * <code>\\uXXXX</code> escape, so a value can never end a line or add a field, whatever reads the log.
 * Text that is not valid UTF-16 still gives a line that every JSON parser accepts.
 */
public final class JsonEncoder {

    private static final int FIRST_PRINTABLE = 0x20;
    private static final int LAST_PRINTABLE = 0x7E;
    private static final int QUOTED_LENGTH = 2;
    private static final int ESCAPE_LENGTH = 6;
    /** Written for half of a character that has no other half: a strict JSON parser refuses such a half. */
    private static final char REPLACEMENT = '\uFFFD';
    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private JsonEncoder() {
        // static helpers only
    }

    /**
     * Appends a value as a quoted JSON string.
     *
     * @param out   where to write
     * @param value the text; never null
     */
    public static void appendString(StringBuilder out, String value) {
        out.append('"');
        for (int i = 0; i < value.length(); i++) {
            appendChar(out, isLoneSurrogate(value, i) ? REPLACEMENT : value.charAt(i));
        }
        out.append('"');
    }

    /**
     * @param c one character of a text
     * @return the number of characters that it takes in the line: 1, 2 for a quote or a backslash, or
     *         6 for an escape. Half of a character has the same length as its replacement.
     */
    static int escapedLength(char c) {
        if (c == '"' || c == '\\') {
            return QUOTED_LENGTH;
        }
        return isPrintable(c) ? 1 : ESCAPE_LENGTH;
    }

    private static boolean isPrintable(char c) {
        return c >= FIRST_PRINTABLE && c <= LAST_PRINTABLE;
    }

    /** @return true for one half of a character outside the basic plane when the other half is not next to it */
    private static boolean isLoneSurrogate(String value, int index) {
        char c = value.charAt(index);
        if (Character.isHighSurrogate(c)) {
            return index + 1 >= value.length() || !Character.isLowSurrogate(value.charAt(index + 1));
        }
        return Character.isLowSurrogate(c) && (index == 0 || !Character.isHighSurrogate(value.charAt(index - 1)));
    }

    private static void appendChar(StringBuilder out, char c) {
        if (c == '"' || c == '\\') {
            out.append('\\').append(c);
        } else if (isPrintable(c)) {
            out.append(c);
        } else {
            out.append("\\u")
                    .append(HEX[(c >> 12) & 0xF])
                    .append(HEX[(c >> 8) & 0xF])
                    .append(HEX[(c >> 4) & 0xF])
                    .append(HEX[c & 0xF]);
        }
    }
}
