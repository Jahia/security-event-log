package org.jahia.community.securityeventlog;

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
    /** Another module posted the event: this module cannot check who posted it. */
    public static final String SOURCE_EVENT_ADMIN = "eventadmin";
    /** This module reports its own state. */
    public static final String SOURCE_SELF = "security-event-log";

    public static final String CONTEXT_REQUEST = "request";
    public static final String CONTEXT_BACKGROUND = "background";

    private EventNames() {
        // constants only
    }
}
