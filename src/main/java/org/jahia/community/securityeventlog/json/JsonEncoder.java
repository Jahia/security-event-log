package org.jahia.community.securityeventlog.json;

/**
 * Writes text as a JSON string that holds printable ASCII only. Every other character becomes a
 * <code>\\uXXXX</code> escape, so a value can never end a line or add a field, whatever reads the log.
 */
public final class JsonEncoder {

    private static final int FIRST_PRINTABLE = 0x20;
    private static final int LAST_PRINTABLE = 0x7E;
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
            appendChar(out, value.charAt(i));
        }
        out.append('"');
    }

    private static void appendChar(StringBuilder out, char c) {
        if (c == '"' || c == '\\') {
            out.append('\\').append(c);
        } else if (c >= FIRST_PRINTABLE && c <= LAST_PRINTABLE) {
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
