package org.jahia.community.securityeventlog.collect;

import org.jahia.bin.filters.AbstractServletFilter;
import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.config.Settings;
import org.jahia.community.securityeventlog.config.WatchedRequest;
import org.jahia.community.securityeventlog.context.ClientIpResolver;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.community.securityeventlog.context.SessionRef;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;

/**
 * Gives every collector the context of the HTTP request, and records the requests that the settings
 * watch, such as a call to the provisioning API.
 * <p>
 * It runs after the session filter of the Jahia core, so the user of the request is known, and after
 * the filter of jahia-sudo, so the real user of an elevated request is known too.
 */
@Component(service = AbstractServletFilter.class, immediate = true)
public class RequestFilter extends AbstractServletFilter {

    private static final Logger LOGGER = LoggerFactory.getLogger(RequestFilter.class);

    /**
     * Before the filter of the core that protects the tools (-3): that filter answers a request that it
     * refuses, and the filters after it never run. {@link RequestUserFilter} gives the user later.
     */
    static final float ORDER = -3.5f;
    static final String REASON_NOT_AUTHENTICATED = "not_authenticated";
    static final String REASON_NOT_AUTHORIZED = "not_authorized";

    private static final int FIRST_REDIRECT_STATUS = 300;
    private static final int FIRST_ERROR_STATUS = 400;
    private static final int STATUS_UNAUTHORIZED = 401;
    private static final int STATUS_FORBIDDEN = 403;

    private SecurityEventLog eventLog;

    public RequestFilter() {
        setFilterName("SecurityEventLogRequestFilter");
        setMatchAllUrls(true);
        setOrder(ORDER);
        setDispatcherTypes(Set.of("REQUEST"));
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Override
    public void init(FilterConfig filterConfig) {
        // nothing to initialize
    }

    @Override
    public void destroy() {
        // nothing to release
    }

    @Override
    public void doFilter(ServletRequest servletRequest, ServletResponse servletResponse, FilterChain chain)
            throws IOException, ServletException {
        if (!(servletRequest instanceof HttpServletRequest)) {
            chain.doFilter(servletRequest, servletResponse);
            return;
        }
        HttpServletRequest request = (HttpServletRequest) servletRequest;
        Settings settings = eventLog.settings();
        String path = pathOf(request);
        // The parameters are read after the chain, so that Jahia reads the body of the request first.
        boolean mayBeWatched = settings.findWatched(request.getMethod(), path) != null;
        RequestContext previous = RequestContext.open(request, ClientIpResolver.resolveSafely(request, settings), null);
        boolean completed = false;
        try {
            chain.doFilter(servletRequest, servletResponse);
            completed = true;
        } finally {
            try {
                if (mayBeWatched) {
                    recordSafely(settings, request, path, completed ? statusOf(servletResponse) : -1);
                }
            } finally {
                RequestContext.restore(previous);
            }
        }
    }

    private void recordSafely(Settings settings, HttpServletRequest request, String path, int status) {
        try {
            WatchedRequest watched = settings.findWatched(request.getMethod(), path, request::getParameter);
            if (watched != null) {
                recordWatched(watched, request, path, status);
            }
        } catch (RuntimeException e) {
            // A failure of the log must never fail the request, or replace the exception of the request.
            eventLog.recordLoss();
            LOGGER.warn("Cannot record the request {} in the security event log: the event is counted as lost", path, e);
        } catch (LinkageError e) {
            // The usual cause is a request that stopped or replaced the module: this bundle can then load
            // no class that it did not use before, and its log has no file any more. The count of lost
            // events is for the other causes, and the server log keeps the trace of the call.
            eventLog.recordLoss();
            LOGGER.warn("Cannot record the request {} {} in the security event log: the event is counted as lost. "
                    + "The request probably stopped or replaced the module", request.getMethod(), path, e);
        }
    }

    private void recordWatched(WatchedRequest watched, HttpServletRequest request, String path, int status) {
        RequestContext context = RequestContext.current();
        boolean identified = context != null && context.isIdentified();
        Outcome outcome = outcomeOf(status, identified);
        // The filter that protects the tools keeps the user that it authenticated in the request.
        String earlyUser = identified ? null : CurrentUser.nameOfAttribute(request.getAttribute(CurrentUser.ATTR_USER));
        SecurityEvent.Builder event = SecurityEvent.builder(watched.getEventType(),
                        EventNames.CATEGORY_ADMINISTRATION, EventNames.SOURCE_REQUEST)
                .outcome(outcome)
                .path(path)
                .sessionRef(SessionRef.of(request))
                .detail("method", request.getMethod());
        if (status >= 0) {
            event.detail("status", Integer.toString(status));
        }
        if (earlyUser != null) {
            event.actor(earlyUser);
        }
        if (outcome == Outcome.DENIED && isRedirect(status)) {
            event.reason(earlyUser == null ? REASON_NOT_AUTHENTICATED : REASON_NOT_AUTHORIZED);
        }
        eventLog.recordEvent(event.build());
    }

    /** The path inside the web application, as the container resolved it: no query, no path parameter. */
    private static String pathOf(HttpServletRequest request) {
        String servletPath = request.getServletPath() == null ? "" : request.getServletPath();
        String pathInfo = request.getPathInfo() == null ? "" : request.getPathInfo();
        return servletPath + pathInfo;
    }

    private static int statusOf(ServletResponse response) {
        return response instanceof HttpServletResponse ? ((HttpServletResponse) response).getStatus() : 0;
    }

    /**
     * @param status     the status of the response, or -1 when the request ended with an exception
     * @param identified false when a filter answered before the authentication of Jahia
     * @return denied for a refusal, and for a redirect that was sent before the authentication
     */
    static Outcome outcomeOf(int status, boolean identified) {
        if (status == STATUS_UNAUTHORIZED || status == STATUS_FORBIDDEN || (isRedirect(status) && !identified)) {
            return Outcome.DENIED;
        }
        return status < 0 || status >= FIRST_ERROR_STATUS ? Outcome.FAILURE : Outcome.SUCCESS;
    }

    private static boolean isRedirect(int status) {
        return status >= FIRST_REDIRECT_STATUS && status < FIRST_ERROR_STATUS;
    }
}
