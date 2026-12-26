package org.jahia.community.securityeventlog.admin;

import org.jahia.services.content.JCRSessionFactory;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.RepositoryException;

/** The permission that lets a user read and change the settings of the module. */
public final class AdminPermission {

    /** The name of the permission. Jahia imports it below the node of the module, and a role names it. */
    public static final String NAME = "securityEventLogAdmin";

    private static final Logger LOGGER = LoggerFactory.getLogger(AdminPermission.class);

    private AdminPermission() {
        // static helpers only
    }

    /**
     * @return true when the user of the current request has the permission on the root of the
     *         repository; false when the answer is not known
     */
    public static boolean currentUserHasIt() {
        try {
            return JCRSessionFactory.getInstance().getCurrentUserSession().getRootNode().hasPermission(NAME);
        } catch (RepositoryException | RuntimeException e) {
            LOGGER.warn("Cannot check the permission {} of the current user: the access is refused", NAME, e);
            return false;
        }
    }
}
