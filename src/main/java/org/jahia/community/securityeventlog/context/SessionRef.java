package org.jahia.community.securityeventlog.context;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * A reference to an HTTP session that is safe to log: the SHA-256 hash of its identifier, in
 * hexadecimal. The Jahia core writes the same hash in its own logs, so the entries can be matched.
 */
public final class SessionRef {

    private static final char[] HEX = "0123456789abcdef".toCharArray();

    private SessionRef() {
        // static helpers only
    }

    /**
     * @param request a request, possibly null
     * @return the reference of its session, or null when it has none; never creates a session
     */
    public static String of(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        try {
            HttpSession session = request.getSession(false);
            return session == null ? null : hash(session.getId());
        } catch (IllegalStateException e) {
            // The session ended while the request ran.
            return null;
        }
    }

    static String hash(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(sessionId.getBytes(StandardCharsets.UTF_8));
            StringBuilder hex = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                hex.append(HEX[(b >> 4) & 0xF]).append(HEX[b & 0xF]);
            }
            return hex.toString();
        } catch (NoSuchAlgorithmException e) {
            // Every Java runtime has SHA-256.
            throw new IllegalStateException(e);
        }
    }
}
