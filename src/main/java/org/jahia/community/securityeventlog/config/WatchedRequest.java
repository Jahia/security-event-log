package org.jahia.community.securityeventlog.config;

/** A kind of HTTP request that the module records, such as a call to the provisioning API. */
public final class WatchedRequest {

    private static final String ANY_METHOD = "*";
    private static final String SEPARATOR = ":";
    private static final int PARTS = 3;

    private final String eventType;
    private final String method;
    private final String pathPrefix;

    private WatchedRequest(String eventType, String method, String pathPrefix) {
        this.eventType = eventType;
        this.method = method;
        this.pathPrefix = pathPrefix;
    }

    /**
     * @param text a rule "EVENT_TYPE:METHOD:/path/prefix"; the method "*" matches every method
     * @return the rule, or null when the text is not valid
     */
    public static WatchedRequest parse(String text) {
        if (text == null) {
            return null;
        }
        String[] parts = text.trim().split(SEPARATOR, PARTS);
        if (parts.length != PARTS) {
            return null;
        }
        String eventType = parts[0].trim();
        String method = parts[1].trim();
        String prefix = parts[2].trim();
        if (!Settings.isEventType(eventType) || method.isEmpty() || !prefix.startsWith("/")) {
            return null;
        }
        return new WatchedRequest(eventType, method, prefix);
    }

    /**
     * @param requestMethod the method of a request
     * @param path          the path of the request inside the web application, already normalised
     * @return true when the request is one that this rule records
     */
    public boolean matches(String requestMethod, String path) {
        if (path == null || !(ANY_METHOD.equals(method) || method.equalsIgnoreCase(requestMethod))) {
            return false;
        }
        return path.equals(pathPrefix) || path.startsWith(pathPrefix.endsWith("/") ? pathPrefix : pathPrefix + "/");
    }

    public String getEventType() {
        return eventType;
    }

    @Override
    public String toString() {
        return eventType + SEPARATOR + method + SEPARATOR + pathPrefix;
    }
}
