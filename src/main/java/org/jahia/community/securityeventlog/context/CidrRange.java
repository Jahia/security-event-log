package org.jahia.community.securityeventlog.context;

import java.net.InetAddress;

/** A range of IP addresses, such as 10.0.0.0/8, or one address. */
public final class CidrRange {

    private static final int BITS_PER_BYTE = 8;

    private final byte[] network;
    private final int prefixLength;
    private final String text;

    private CidrRange(byte[] network, int prefixLength, String text) {
        this.network = network;
        this.prefixLength = prefixLength;
        this.text = text;
    }

    /**
     * @param text an address or an address with a prefix length, such as 192.168.1.0/24 or ::1
     * @return the range, or null when the text is not valid
     */
    public static CidrRange parse(String text) {
        if (text == null) {
            return null;
        }
        String trimmed = text.trim();
        int slash = trimmed.indexOf('/');
        InetAddress address = IpLiterals.parse(slash < 0 ? trimmed : trimmed.substring(0, slash));
        if (address == null) {
            return null;
        }
        byte[] bytes = address.getAddress();
        int maxPrefix = bytes.length * BITS_PER_BYTE;
        int prefix = maxPrefix;
        if (slash >= 0) {
            prefix = parsePrefix(trimmed.substring(slash + 1), maxPrefix);
            if (prefix < 0) {
                return null;
            }
        }
        return new CidrRange(bytes, prefix, trimmed);
    }

    /** @return the number of bits that an address must share with this range */
    public int getPrefixLength() {
        return prefixLength;
    }

    /** @return the number of bits of an address of this range: 32 for IPv4, 128 for IPv6 */
    public int getAddressBits() {
        return network.length * BITS_PER_BYTE;
    }

    private static int parsePrefix(String text, int maxPrefix) {
        try {
            int prefix = Integer.parseInt(text);
            return prefix >= 0 && prefix <= maxPrefix ? prefix : -1;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /**
     * @param address an address, possibly null
     * @return true when the address is in this range; an IPv4 address is never in an IPv6 range
     */
    public boolean contains(InetAddress address) {
        if (address == null) {
            return false;
        }
        byte[] bytes = address.getAddress();
        if (bytes.length != network.length) {
            return false;
        }
        int fullBytes = prefixLength / BITS_PER_BYTE;
        for (int i = 0; i < fullBytes; i++) {
            if (bytes[i] != network[i]) {
                return false;
            }
        }
        int restBits = prefixLength % BITS_PER_BYTE;
        if (restBits == 0) {
            return true;
        }
        int mask = (0xFF << (BITS_PER_BYTE - restBits)) & 0xFF;
        return (bytes[fullBytes] & mask) == (network[fullBytes] & mask);
    }

    @Override
    public String toString() {
        return text;
    }
}
