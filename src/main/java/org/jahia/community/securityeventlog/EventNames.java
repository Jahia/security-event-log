package org.jahia.community.securityeventlog;

import java.util.Set;

/** The names that the collectors of this module write. They are part of the format of the log. */
public final class EventNames {

    /**
     * The version of the format of a log line. Version 2.0 writes the lists of the detail as arrays,
     * names the cut fields in the field "truncated" and adds the outcome "unknown".
     */
    public static final String SCHEMA_VERSION = "2.0";

    /** The topic prefix on which another module posts an event. The last part is the event type. */
    public static final String EXTERNAL_TOPIC_PREFIX = "org/jahia/community/security/audit/";

    public static final String CATEGORY_AUTHENTICATION = "authentication";
    public static final String CATEGORY_USER = "user";
    public static final String CATEGORY_GROUP = "group";
    public static final String CATEGORY_ACCESS = "access-control";
    public static final String CATEGORY_TOKEN = "api-token";
    public static final String CATEGORY_MODULE = "module";
    public static final String CATEGORY_CONFIGURATION = "configuration";
    public static final String CATEGORY_ADMINISTRATION = "administration";
    public static final String CATEGORY_AUDIT = "audit-log";
    public static final String CATEGORY_EXTERNAL = "external";

    /** The collector read an event of the Jahia core. */
    public static final String SOURCE_CORE = "core";
    /** The collector saw a change in the content repository. */
    public static final String SOURCE_JCR = "jcr";
    /** The collector saw the result of the authentication of a request. */
    public static final String SOURCE_VALVE = "valve";
    /** The collector saw an HTTP request. */
    public static final String SOURCE_REQUEST = "request";
    /** The collector saw an event of the OSGi framework. */
    public static final String SOURCE_OSGI = "osgi";
    /** The collector compared the settings of Jahia with the ones of the last start. */
    public static final String SOURCE_SETTINGS = "settings";
    /** Another module posted the event: this module cannot check who posted it. */
    public static final String SOURCE_EVENT_ADMIN = "eventadmin";
    /** This module reports its own state. */
    public static final String SOURCE_SELF = "security-event-log";

    public static final String CONTEXT_REQUEST = "request";
    public static final String CONTEXT_BACKGROUND = "background";

    /** The keys of the configuration whose stored value is not valid, or is valid only in part. */
    public static final String DETAIL_INVALID_KEYS = "invalidKeys";
    /** The event types that start with this text tell the state of the log itself. */
    public static final String LOG_TYPE_PREFIX = "AUDIT_";
    /** The event types that the collectors of this module write. A unit test compares them with the README. */
    private static final Set<String> COLLECTOR_TYPES = Set.of(
            "LOGIN_SUCCESS", "LOGIN_FAILURE", "LOGOUT",
            "USER_CREATED", "USER_DELETED", "USER_UPDATED", "USER_PASSWORD_CHANGED", "USER_LOCK_CHANGED",
            "GROUP_CREATED", "GROUP_DELETED", "GROUP_UPDATED",
            "GROUP_MEMBER_ADDED", "GROUP_MEMBER_REMOVED", "GROUP_MEMBER_CHANGED",
            "API_TOKEN_CREATED", "API_TOKEN_DELETED", "API_TOKEN_UPDATED",
            "ACL_ENTRY_ADDED", "ACL_ENTRY_REMOVED", "ACL_ENTRY_CHANGED", "ACL_INHERITANCE_CHANGED", "ACL_REMOVED",
            "ROLE_CREATED", "ROLE_DELETED", "ROLE_UPDATED",
            "MODULE_INSTALLED", "MODULE_UPDATED", "MODULE_UNINSTALLED", "MODULE_STARTED", "MODULE_STOPPED",
            "OSGI_CONFIG_UPDATED", "OSGI_CONFIG_DELETED",
            "JAHIA_SETTINGS_CHANGED", "JAHIA_SETTINGS_REFERENCE_CREATED");

    private EventNames() {
        // constants only
    }

    /**
     * @param eventType an event type
     * @return true when a collector or the log itself writes this type: a rule of the settings cannot
     *         take it, because its lines would look like the lines of the collector
     */
    public static boolean isTypeOfTheModule(String eventType) {
        return eventType.startsWith(LOG_TYPE_PREFIX) || COLLECTOR_TYPES.contains(eventType);
    }
}
