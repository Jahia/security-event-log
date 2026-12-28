package org.jahia.community.securityeventlog.config;

import org.jahia.community.securityeventlog.EventNames;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** A kind of HTTP request that the module records, such as a call to the provisioning API. */
public final class WatchedRequest {

    private static final String ANY_METHOD = "*";
    private static final String SEPARATOR = ":";
    private static final int PARTS = 3;
    private static final char CONDITION_START = '?';
    private static final Pattern CONDITION = Pattern.compile("([A-Za-z0-9_.-]{1,64})=([A-Za-z0-9_.-]{1,64})");

    /** A path in which each percent sign starts an escape of two hexadecimal digits. */
    private static final Pattern ESCAPED_PATH = Pattern.compile("(?:[^%]++|%[0-9A-Fa-f]{2})*+");
    /** The parts that the container removes from the path of a request. */
    private static final Set<String> NOT_IN_A_PATH = Set.of("", ".", "..");
    /** What the decoder writes for bytes that are not UTF-8. */
    private static final char NOT_A_CHARACTER = '\uFFFD';

    private final String eventType;
    private final String method;
    /** The path as the rule writes it. */
    private final String pathPrefix;
    /** The path with its escapes decoded: the container gives the path of a request in this form. */
    private final String decodedPrefix;
    private final String parameterName;
    private final String parameterValue;

    private WatchedRequest(String eventType, String method, String pathPrefix, String parameterName, String parameterValue) {
        this.eventType = eventType;
        this.method = method;
        this.pathPrefix = pathPrefix;
        this.decodedPrefix = decode(pathPrefix);
        this.parameterName = parameterName;
        this.parameterValue = parameterValue;
    }

    /**
     * @param text a rule "EVENT_TYPE:METHOD:/path/prefix", or "EVENT_TYPE:METHOD:/path/prefix?name=value"
     *             for the requests that have this value of this parameter; the method "*" matches every
     *             method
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
        String target = parts[2].trim();
        int condition = target.indexOf(CONDITION_START);
        String prefix = condition < 0 ? target : target.substring(0, condition);
        if (!Settings.isEventType(eventType) || EventNames.isTypeOfTheModule(eventType)) {
            return null;
        }
        if (method.isEmpty() || !isPathOfARequest(prefix)) {
            return null;
        }
        if (condition < 0) {
            return new WatchedRequest(eventType, method, prefix, null, null);
        }
        Matcher matcher = CONDITION.matcher(target.substring(condition + 1));
        return matcher.matches() ? new WatchedRequest(eventType, method, prefix, matcher.group(1), matcher.group(2)) : null;
    }

    /**
     * @param requestMethod the method of a request
     * @param path          the path of the request inside the web application, already normalised
     * @return true when the method and the path are the ones of this rule
     */
    public boolean matches(String requestMethod, String path) {
        if (path == null || !(ANY_METHOD.equals(method) || method.equalsIgnoreCase(requestMethod))) {
            return false;
        }
        return path.equals(decodedPrefix) || path.startsWith(decodedPrefix.endsWith("/") ? decodedPrefix : decodedPrefix + "/");
    }

    /**
     * The container gives a path that it cleaned: a rule with another path would look right and
     * record nothing.
     *
     * @return false for a path with an empty, "." or ".." part, a parameter after ";", a backslash, a
     *         control character or an escape that is not valid
     */
    private static boolean isPathOfARequest(String prefix) {
        String path = prefix.startsWith("/") && prefix.indexOf(';') < 0 ? decode(prefix) : null;
        if (path == null || path.chars().anyMatch(c -> c == '\\' || Character.isISOControl(c))) {
            return false;
        }
        String[] parts = path.substring(1).split("/", -1);
        for (int i = 0; i < parts.length; i++) {
            boolean isAfterTheLastSlash = i == parts.length - 1 && parts[i].isEmpty();
            if (!isAfterTheLastSlash && NOT_IN_A_PATH.contains(parts[i])) {
                return false;
            }
        }
        return true;
    }

    /** @return the path with each %XX escape decoded as UTF-8, or null when an escape is not valid */
    private static String decode(String path) {
        if (path.indexOf('%') < 0) {
            return path;
        }
        if (!ESCAPED_PATH.matcher(path).matches()) {
            return null;
        }
        // The decoder reads a plus sign as a space, which is right for a query and wrong for a path.
        String decoded = URLDecoder.decode(path.replace("+", "%2B"), StandardCharsets.UTF_8);
        return decoded.indexOf(NOT_A_CHARACTER) < 0 ? decoded : null;
    }

    /**
     * @param parameters gives the first value of a parameter of the request, or null
     * @return true when the rule has no condition on a parameter, or when the request has the value
     */
    public boolean matchesParameter(UnaryOperator<String> parameters) {
        return parameterName == null || parameterValue.equals(parameters.apply(parameterName));
    }

    public String getEventType() {
        return eventType;
    }

    /** @return the rule as {@link #toString()} gives it, without the value of its condition: "...?name" */
    public String withoutValue() {
        String rule = eventType + SEPARATOR + method + SEPARATOR + pathPrefix;
        return parameterName == null ? rule : rule + CONDITION_START + parameterName;
    }

    @Override
    public String toString() {
        return parameterName == null ? withoutValue() : withoutValue() + "=" + parameterValue;
    }
}
