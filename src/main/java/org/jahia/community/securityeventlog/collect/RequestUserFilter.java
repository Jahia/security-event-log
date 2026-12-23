package org.jahia.community.securityeventlog.collect;

import org.jahia.bin.filters.AbstractServletFilter;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.osgi.service.component.annotations.Component;

import javax.servlet.FilterChain;
import javax.servlet.FilterConfig;
import javax.servlet.ServletException;
import javax.servlet.ServletRequest;
import javax.servlet.ServletResponse;
import javax.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.util.Set;
import java.util.function.Supplier;

/**
 * Gives the user of the request to the context that {@link RequestFilter} opened. Jahia knows the user
 * only after its session filter, and forgets it when that filter ends, so one filter cannot both see
 * the requests that are refused early and read the user.
 */
@Component(service = AbstractServletFilter.class, immediate = true)
public class RequestUserFilter extends AbstractServletFilter {

    /** After the core session filter (-1) and the jahia-sudo filter (-0.5), before the URL rewriting (1). */
    static final float ORDER = -0.4f;

    private Supplier<String> currentUser = CurrentUser::name;

    public RequestUserFilter() {
        setFilterName("SecurityEventLogRequestUserFilter");
        setMatchAllUrls(true);
        setOrder(ORDER);
        setDispatcherTypes(Set.of("REQUEST"));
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
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain) throws IOException, ServletException {
        if (request instanceof HttpServletRequest) {
            String user = currentUser.get();
            RequestContext.identify(user != null ? user : ((HttpServletRequest) request).getRemoteUser());
        }
        chain.doFilter(request, response);
    }
}
