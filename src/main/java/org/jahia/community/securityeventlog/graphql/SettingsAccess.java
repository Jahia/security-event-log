package org.jahia.community.securityeventlog.graphql;

import org.jahia.community.securityeventlog.admin.SettingsService;
import org.jahia.modules.graphql.provider.dxm.DataFetchingException;
import org.jahia.osgi.BundleUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.function.Function;

/** Calls the settings service for a GraphQL field, and turns its refusals into GraphQL errors. */
final class SettingsAccess {

    private static final Logger LOGGER = LoggerFactory.getLogger(SettingsAccess.class);

    private SettingsAccess() {
        // static helpers only
    }

    /**
     * @param call what the field does with the service
     * @param <T>  the type of the answer
     * @return the answer of the call
     * @throws DataFetchingException with a text that names no detail of the server, when the service is
     *                               absent, refuses the user or fails
     */
    static <T> T call(Function<SettingsService, T> call) {
        SettingsService service = BundleUtils.getOsgiService(SettingsService.class, null);
        if (service == null) {
            throw new DataFetchingException("The Security Event Log module is not ready");
        }
        try {
            return call.apply(service);
        } catch (SecurityException e) {
            throw new DataFetchingException("Permission denied");
        } catch (RuntimeException e) {
            LOGGER.error("Cannot answer a query about the settings of the security event log", e);
            throw new DataFetchingException("The settings of the Security Event Log module are not available");
        }
    }
}
