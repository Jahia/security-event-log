package org.jahia.community.securityeventlog.context;

import javax.servlet.http.HttpServletRequest;

/**
 * What the module knows about the HTTP request of the current thread. The servlet filter of the
 * module opens it and closes it, so a collector that runs on the request thread can read it.
 */
public final class RequestContext {

    private static final ThreadLocal<RequestContext> CURRENT = new ThreadLocal<>();

    private final HttpServletRequest request;
    private final String clientIp;
    private final String user;
    private final boolean identified;

    private RequestContext(HttpServletRequest request, String clientIp, String user, boolean identified) {
        this.request = request;
        this.clientIp = clientIp;
        this.user = user;
        this.identified = identified;
    }

    /**
     * Sets the context of the current thread.
     *
     * @param request  the request
     * @param clientIp the address of the client
     * @param user     the name of the user of the request, or null for a guest
     * @return the context that was set before, possibly null: give it to {@link #restore}
     */
    public static RequestContext open(HttpServletRequest request, String clientIp, String user) {
        RequestContext previous = CURRENT.get();
        CURRENT.set(new RequestContext(request, clientIp, user, false));
        return previous;
    }

    /**
     * Records that Jahia authenticated the request of the current thread. Does nothing outside a request.
     *
     * @param user the name of the user of the request, or null for a guest
     */
    public static void identify(String user) {
        RequestContext current = CURRENT.get();
        if (current != null) {
            CURRENT.set(new RequestContext(current.request, current.clientIp, user, true));
        }
    }

    /** Puts back the context that {@link #open} returned. A null context clears the thread. */
    public static void restore(RequestContext previous) {
        if (previous == null) {
            CURRENT.remove();
        } else {
            CURRENT.set(previous);
        }
    }

    /** @return the context of the current thread, or null outside a request */
    public static RequestContext current() {
        return CURRENT.get();
    }

    public HttpServletRequest getRequest() {
        return request;
    }

    public String getClientIp() {
        return clientIp;
    }

    /** @return the name of the user that the request runs as, or null for a guest */
    public String getUser() {
        return user;
    }

    /** @return true when the request went through the authentication of Jahia, also as a guest */
    public boolean isIdentified() {
        return identified;
    }
}
