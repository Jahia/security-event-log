package org.jahia.community.securityeventlog.collect;

import org.jahia.services.content.JCRSessionFactory;
import org.jahia.services.usermanager.JahiaUser;
import org.jahia.services.usermanager.JahiaUserManagerService;

/** Reads the user that the current thread runs as. */
final class CurrentUser {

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

    /** @return the name of the user, or null for no user or a guest */
    static String nameOf(JahiaUser user) {
        return user == null || JahiaUserManagerService.isGuest(user) ? null : user.getUsername();
    }
}
