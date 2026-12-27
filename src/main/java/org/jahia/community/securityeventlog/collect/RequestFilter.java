package org.jahia.community.securityeventlog.collect;

import org.jahia.bin.filters.AbstractServletFilter;
import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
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

import javax.servlet.AsyncEvent;
import javax.servlet.AsyncListener;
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
    /** The request ended with an exception: the container chooses the status later. */
    private static final int STATUS_EXCEPTION = -1;

    private SecurityEventLog eventLog;
    private LossCounter losses;

    public RequestFilter() {
        setFilterName("SecurityEventLogRequestFilter");
        setMatchAllUrls(true);
        setOrder(ORDER);
        setDispatcherTypes(Set.of("REQUEST"));
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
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
        Visit visit = open((HttpServletRequest) servletRequest);
        boolean completed = false;
        try {
            chain.doFilter(servletRequest, servletResponse);
            completed = true;
        } finally {
            close(visit, servletResponse, completed);
        }
    }

    /**
     * Sets the context of the request, and finds out whether a rule can match the request. The
     * parameters are read after the chain, so that Jahia reads the body of the request first.
     *
     * @return the visit of the request, or null when the module cannot follow the request
     */
    @SuppressWarnings("java:S1181") // The Error is caught on purpose: a failure of the log never fails the request.
    private Visit open(HttpServletRequest request) {
        try {
            Settings settings = eventLog.settings();
            String path = pathOf(request);
            boolean mayBeWatched = settings.findWatched(request.getMethod(), path) != null;
            String clientIp = ClientIpResolver.resolveSafely(request, settings);
            Visit visit = new Visit(request, path, mayBeWatched ? settings : null, RequestContext.current());
            RequestContext.open(request, clientIp, null);
            return visit;
        } catch (RuntimeException | Error e) {
            losses.lose("a request", e);
            return null;
        }
    }

    /**
     * Records the request when a rule matches it, and puts back the context of the thread. Nothing
     * leaves this method, so the exception of the request always reaches the container.
     */
    @SuppressWarnings("java:S1181") // The Error is caught on purpose: see above.
    private void close(Visit visit, ServletResponse response, boolean completed) {
        if (visit == null) {
            return;
        }
        try {
            if (visit.settings != null && !(completed && recordsAtTheEnd(visit, response))) {
                record(visit, completed ? statusOf(response) : STATUS_EXCEPTION);
            }
        } catch (RuntimeException | Error e) {
            losses.lose("the request " + visit.path, e);
        } finally {
            RequestContext.restore(visit.previous);
        }
    }

    /**
     * An asynchronous request goes on after the chain: its status is known when the container ends it.
     *
     * @return true when a listener records the request at its end, false when the request is over
     */
    private boolean recordsAtTheEnd(Visit visit, ServletResponse response) {
        if (!visit.request.isAsyncStarted()) {
            return false;
        }
        try {
            visit.request.getAsyncContext().addListener(new EndOfRequest(visit, response, RequestContext.current()));
            return true;
        } catch (IllegalStateException e) {
            LOGGER.debug("The asynchronous request {} is already over", visit.path, e);
            return false;
        }
    }

    private void record(Visit visit, int status) {
        try {
            HttpServletRequest request = visit.request;
            WatchedRequest watched = visit.settings.findWatched(request.getMethod(), visit.path, request::getParameter);
            if (watched != null) {
                recordWatched(watched, request, visit.path, status);
            }
        } catch (LinkageError e) {
            // The usual cause is a request that stopped or replaced the module: this bundle can then load
            // no class that it did not use before, and its log has no file any more. The count of lost
            // events is for the other causes, and the server log keeps the trace of the call.
            losses.lose("the request " + visit.request.getMethod() + ' ' + visit.path + ", which probably stopped or replaced the module,", e);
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
        if (status != STATUS_EXCEPTION) {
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

    /** What the filter knows of one request from its start to its end. */
    private static final class Visit {

        private final HttpServletRequest request;
        private final String path;
        /** The settings at the start of the request, or null when no rule can match the request. */
        private final Settings settings;
        /** The context of the thread before the request, possibly null. */
        private final RequestContext previous;

        Visit(HttpServletRequest request, String path, Settings settings, RequestContext previous) {
            this.request = request;
            this.path = path;
            this.settings = settings;
            this.previous = previous;
        }
    }

    /**
     * Records an asynchronous request when the container ends it. The container can call the listener
     * on any thread, so the listener gives the context of the request to that thread for one line.
     */
    private final class EndOfRequest implements AsyncListener {

        private final Visit visit;
        private final ServletResponse response;
        private final RequestContext context;

        EndOfRequest(Visit visit, ServletResponse response, RequestContext context) {
            this.visit = visit;
            this.response = response;
            this.context = context;
        }

        @Override
        @SuppressWarnings("java:S1181") // The Error is caught on purpose, and counted: see close().
        public void onComplete(AsyncEvent event) {
            RequestContext ofThread = RequestContext.current();
            RequestContext.restore(context);
            try {
                record(visit, statusOf(response));
            } catch (RuntimeException | Error e) {
                losses.lose("the request " + visit.path, e);
            } finally {
                RequestContext.restore(ofThread);
            }
        }

        @Override
        public void onTimeout(AsyncEvent event) {
            // The container still ends the request, with the status of the timeout.
        }

        @Override
        public void onError(AsyncEvent event) {
            // The container still ends the request, with the status of the error.
        }

        @Override
        public void onStartAsync(AsyncEvent event) {
            // The container forgets the listeners when the request starts another asynchronous part.
            event.getAsyncContext().addListener(this);
        }
    }
}
