package org.jahia.community.securityeventlog.context;

import javax.servlet.http.HttpServletRequest;

/**
 * The two users of a request that the jahia-sudo module elevated: the real user, and the account
 * that the request runs as. jahia-sudo sets two request attributes on such a request. This module
 * only reads them, and works the same when jahia-sudo is not installed.
 * <p>
 * jahia-sudo also sets a logging key that joins the two names with {@code " as "}. The module never
 * reads it: a name can hold that text, so the key cannot be read back, and a pooled thread can keep
 * an old key. Outside a request, an event has no real user.
 */
public final class SudoIdentity {

    static final String ATTR_REAL_USER = "org.jahia.community.sudo.realUser";
    static final String ATTR_TARGET_USER = "org.jahia.community.sudo.targetUser";

    private final String realUser;
    private final String targetUser;

    private SudoIdentity(String realUser, String targetUser) {
        this.realUser = realUser;
        this.targetUser = targetUser;
    }

    /**
     * @param request the request of the current thread, or null outside a request
     * @return the identity of the elevation, or null when the request is not elevated
     */
    public static SudoIdentity of(HttpServletRequest request) {
        if (request == null) {
            return null;
        }
        Object real = request.getAttribute(ATTR_REAL_USER);
        Object target = request.getAttribute(ATTR_TARGET_USER);
        return real instanceof String && target instanceof String ? new SudoIdentity((String) real, (String) target) : null;
    }

    public String getRealUser() {
        return realUser;
    }

    public String getTargetUser() {
        return targetUser;
    }
}
