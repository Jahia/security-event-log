package org.jahia.community.securityeventlog.context;

import org.jahia.community.securityeventlog.config.Settings;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import java.net.InetAddress;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;

/**
 * Finds the address of the client of a request. The address of the connection is the answer, unless
 * the connection comes from a proxy that the settings trust: then the header of the proxy is read.
 * A header that any client can send is never trusted on its own.
 */
public final class ClientIpResolver {

    private static final Logger LOGGER = LoggerFactory.getLogger(ClientIpResolver.class);
    private static final String SEPARATOR = ",";

    private ClientIpResolver() {
        // static helpers only
    }

    /**
     * @param request  the request
     * @param settings the settings in force
     * @return the address of the client, or the address of the connection when the header gives none
     */
    public static String resolve(HttpServletRequest request, Settings settings) {
        String remote = request.getRemoteAddr();
        String headerName = settings.getClientIpHeader();
        if (headerName.isEmpty() || !isTrusted(remote, settings.getTrustedProxies())) {
            return remote;
        }
        return fromHeader(remote, headerOf(request, headerName), settings.getTrustedProxies());
    }

    /**
     * A header that cannot be read must never fail a request or lose an event: the address of the
     * connection is the answer then.
     *
     * @param request  the request
     * @param settings the settings in force
     * @return the address of the client, or the address of the connection
     */
    public static String resolveSafely(HttpServletRequest request, Settings settings) {
        try {
            return resolve(request, settings);
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot read the address of the client from the request: the address of the connection is used", e);
            return request.getRemoteAddr();
        }
    }

    /**
     * A proxy can add a header line of its own and leave the line of the client before it, so the
     * value is every line of the header, in the order of the request.
     */
    private static String headerOf(HttpServletRequest request, String headerName) {
        Enumeration<String> lines = request.getHeaders(headerName);
        if (lines == null || !lines.hasMoreElements()) {
            return null;
        }
        return String.join(SEPARATOR, Collections.list(lines));
    }

    /**
     * Reads the header from the right, which is the side that the nearest proxy wrote. The first
     * address that is not a trusted proxy is the client. An entry that is not an address ends the
     * reading: what is on its left cannot be trusted.
     */
    static String fromHeader(String remote, String header, List<CidrRange> trusted) {
        if (header == null) {
            return remote;
        }
        String[] entries = header.split(SEPARATOR);
        String candidate = remote;
        for (int i = entries.length - 1; i >= 0; i--) {
            String entry = entries[i].trim();
            InetAddress address = IpLiterals.parse(entry);
            if (address == null) {
                return candidate;
            }
            candidate = entry;
            if (!isTrusted(address, trusted)) {
                return candidate;
            }
        }
        return candidate;
    }

    private static boolean isTrusted(String text, List<CidrRange> trusted) {
        return isTrusted(IpLiterals.parse(text), trusted);
    }

    private static boolean isTrusted(InetAddress address, List<CidrRange> trusted) {
        if (address == null) {
            return false;
        }
        for (CidrRange range : trusted) {
            if (range.contains(address)) {
                return true;
            }
        }
        return false;
    }
}
