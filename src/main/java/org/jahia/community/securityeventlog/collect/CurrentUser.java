package org.jahia.community.securityeventlog.collect;

import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.usermanager.JahiaUser;
import org.jahia.services.usermanager.JahiaUserManagerService;

/** Reads the user that the current thread runs as. */
final class CurrentUser {

    /**
     * The request and session attribute in which Jahia keeps the user: org.jahia.api.Constants.SESSION_USER.
     */
    static final String ATTR_USER = "org.jahia.usermanager.jahiauser";

    private CurrentUser() {
        // static helpers only
    }

    /** @return the name of the current user of Jahia, or null for a guest or outside a request */
    static String name() {
        try {
            return nameOf(JCRSessionFactory.getInstance().getCurrentUser());
        } catch (RuntimeException e) {
            // The core is not ready, or stops: an event then has no user.
            return null;
        }
    }

    /**
     * @param attribute the value of {@link #ATTR_USER} in a request or in a session
     * @return the name of that user, or null when the value is not a user, or is a guest
     */
    static String nameOfAttribute(Object attribute) {
        return attribute instanceof JahiaUser ? nameOf((JahiaUser) attribute) : null;
    }

    /** @return the name of the user, or null for no user or a guest */
    static String nameOf(JahiaUser user) {
        return user == null || JahiaUserManagerService.isGuest(user) ? null : user.getUsername();
    }
}
