package org.jahia.community.securityeventlog.context;

import org.slf4j.MDC;

import javax.servlet.http.HttpServletRequest;

/**
 * The two users of a request that the jahia-sudo module elevated: the real user, and the account
 * that the request runs as. jahia-sudo sets two request attributes and one logging key on such a
 * request. This module only reads them, and works the same when jahia-sudo is not installed.
 */
public final class SudoIdentity {

    static final String ATTR_REAL_USER = "org.jahia.community.sudo.realUser";
    static final String ATTR_TARGET_USER = "org.jahia.community.sudo.targetUser";
    static final String MDC_KEY = "sudo";
    private static final String MDC_SEPARATOR = " as ";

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
        if (request != null) {
            Object real = request.getAttribute(ATTR_REAL_USER);
            Object target = request.getAttribute(ATTR_TARGET_USER);
            if (real instanceof String && target instanceof String) {
                return new SudoIdentity((String) real, (String) target);
            }
        }
        return fromLoggingKey(MDC.get(MDC_KEY));
    }

    static SudoIdentity fromLoggingKey(String value) {
        if (value == null) {
            return null;
        }
        int separator = value.indexOf(MDC_SEPARATOR);
        if (separator <= 0 || separator + MDC_SEPARATOR.length() >= value.length()) {
            return null;
        }
        return new SudoIdentity(value.substring(0, separator), value.substring(separator + MDC_SEPARATOR.length()));
    }

    public String getRealUser() {
        return realUser;
    }

    public String getTargetUser() {
        return targetUser;
    }
}
