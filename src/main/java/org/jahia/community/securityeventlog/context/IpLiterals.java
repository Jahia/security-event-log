package org.jahia.community.securityeventlog.context;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Reads an IP address from text without any name lookup. */
public final class IpLiterals {

    private static final int MAX_LENGTH = 45;
    private static final int IPV4_PARTS = 4;
    private static final int MAX_PART_LENGTH = 3;
    private static final int MAX_PART_VALUE = 255;

    private IpLiterals() {
        // static helpers only
    }

    /**
     * @param text the text of an IPv4 or IPv6 address, possibly null
     * @return the address, or null when the text is not the literal form of an address
     */
    public static InetAddress parse(String text) {
        if (text == null || text.isEmpty() || text.length() > MAX_LENGTH || !looksLikeLiteral(text)) {
            return null;
        }
        try {
            // The text holds digits, hex letters, dots and colons only, and starts with none of the dots:
            // the JDK reads such a text as a literal or refuses it, so this call resolves no name.
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    static boolean looksLikeLiteral(String text) {
        if (text.charAt(0) == '.') {
            // The JDK takes a text that starts with a dot for a host name.
            return false;
        }
        boolean colon = text.indexOf(':') >= 0;
        int dots = 0;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            boolean digit = c >= '0' && c <= '9';
            boolean hex = (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (c == '.') {
                dots++;
            } else if (!digit && !(colon && (hex || c == ':'))) {
                return false;
            }
        }
        // Without a colon the text must be the four parts of an IPv4 address: "1" or "1.2" is a name form.
        return colon || (dots == IPV4_PARTS - 1 && hasIpv4Parts(text));
    }

    /** A part that is not a number from 0 to 255 would make the JDK look the text up as a host name. */
    private static boolean hasIpv4Parts(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != IPV4_PARTS) {
            return false;
        }
        for (String part : parts) {
            if (part.isEmpty() || part.length() > MAX_PART_LENGTH || Integer.parseInt(part) > MAX_PART_VALUE) {
                return false;
            }
        }
        return true;
    }
}
