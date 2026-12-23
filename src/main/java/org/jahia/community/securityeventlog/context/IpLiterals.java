package org.jahia.community.securityeventlog.context;

import java.net.InetAddress;
import java.net.UnknownHostException;

/** Reads an IP address from text without any name lookup. */
public final class IpLiterals {

    private static final int MAX_LENGTH = 45;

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
            // The text holds digits, hex letters, dots and colons only, so this call resolves no name.
            return InetAddress.getByName(text);
        } catch (UnknownHostException e) {
            return null;
        }
    }

    private static boolean looksLikeLiteral(String text) {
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
        return colon || dots == 3;
    }
}
