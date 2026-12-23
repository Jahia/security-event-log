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

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Gives every collector the context of the HTTP request, and records the requests that the settings
 * watch, such as a call to the provisioning API.
 * <p>
 * It runs after the session filter of the Jahia core, so the user of the request is known, and after
 * the filter of jahia-sudo, so the real user of an elevated request is known too.
 */
@Component(service = AbstractServletFilter.class, immediate = true)
public class RequestFilter extends AbstractServletFilter {

    /** After the core session filter (-1) and the jahia-sudo filter (-0.5), before the URL rewriting (1). */
    static final float ORDER = -0.4f;

    private static final int FIRST_ERROR_STATUS = 400;
    private static final int STATUS_UNAUTHORIZED = 401;
    private static final int STATUS_FORBIDDEN = 403;

    private SecurityEventLog eventLog;
    private Supplier<String> currentUser = CurrentUser::name;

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

    /** For the tests. */
    void setCurrentUser(Supplier<String> currentUser) {
        this.currentUser = currentUser;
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
        WatchedRequest watched = settings.findWatched(request.getMethod(), path);
        RequestContext previous = RequestContext.open(request, ClientIpResolver.resolve(request, settings), userOf(request));
        boolean completed = false;
        try {
            chain.doFilter(servletRequest, servletResponse);
            completed = true;
        } finally {
            try {
                if (watched != null) {
                    recordWatched(watched, request, path, completed ? statusOf(servletResponse) : -1);
                }
            } finally {
                RequestContext.restore(previous);
            }
        }
    }

    private String userOf(HttpServletRequest request) {
        String user = currentUser.get();
        return user != null ? user : request.getRemoteUser();
    }

    private void recordWatched(WatchedRequest watched, HttpServletRequest request, String path, int status) {
        SecurityEvent.Builder event = SecurityEvent.builder(watched.getEventType(),
                        EventNames.CATEGORY_ADMINISTRATION, EventNames.SOURCE_REQUEST)
                .outcome(outcomeOf(status))
                .path(path)
                .sessionRef(SessionRef.of(request))
                .detail("method", request.getMethod());
        if (status >= 0) {
            event.detail("status", Integer.toString(status));
        }
        eventLog.record(event.build());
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

    /** A status of -1 means that the request ended with an exception. */
    static Outcome outcomeOf(int status) {
        if (status == STATUS_UNAUTHORIZED || status == STATUS_FORBIDDEN) {
            return Outcome.DENIED;
        }
        return status < 0 || status >= FIRST_ERROR_STATUS ? Outcome.FAILURE : Outcome.SUCCESS;
    }
}
