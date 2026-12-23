package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.Outcome;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.context.ClientIpResolver;
import org.jahia.community.securityeventlog.json.FieldCleaner;
import org.jahia.params.valves.AuthValveContext;
import org.jahia.params.valves.BaseAuthValve;
import org.jahia.params.valves.LoginEngineAuthValveImpl;
import org.jahia.pipelines.Pipeline;
import org.jahia.pipelines.PipelineException;
import org.jahia.pipelines.valves.ValveContext;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import java.util.Locale;

/**
 * Records the logins that fail. The Jahia core sends no event for them, so this valve sits first in
 * the authentication pipeline and reads the result when the other valves are done.
 * <p>
 * It never changes the result of the authentication, and it never reads a credential.
 */
@Component(service = {}, immediate = true)
public final class LoginFailureValve extends BaseAuthValve {

    static final String EVENT_LOGIN_FAILURE = "LOGIN_FAILURE";
    static final String VALVE_ID = "securityEventLogLoginFailureValve";
    static final String REASON_CREDENTIALS_REJECTED = "credentials_rejected";
    private static final String ATTR_RECORDED = LoginFailureValve.class.getName() + ".recorded";
    /** A longer name is cut: any client can send a failed login, and each one becomes a line. */
    private static final int MAX_NAME_LENGTH = 100;
    private static final Logger LOGGER = LoggerFactory.getLogger(LoginFailureValve.class);

    private static final String AUTHORIZATION = "Authorization";
    private static final String METHOD_FORM = "form";
    private static final String METHOD_OTHER = "other";
    private static final int MAX_SCHEME_LENGTH = 16;

    private Pipeline authPipeline;
    private SecurityEventLog eventLog;

    @Reference(target = "(type=authentication)")
    public void setAuthPipeline(Pipeline authPipeline) {
        this.authPipeline = authPipeline;
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Activate
    public void start() {
        setId(VALVE_ID);
        removeValve(authPipeline);
        addValve(authPipeline, 0, null, null);
    }

    @Deactivate
    public void stop() {
        removeValve(authPipeline);
    }

    @Override
    public void invoke(Object context, ValveContext valveContext) throws PipelineException {
        try {
            valveContext.invokeNext(context);
        } finally {
            if (context instanceof AuthValveContext) {
                recordFailure((AuthValveContext) context);
            }
        }
    }

    private void recordFailure(AuthValveContext authContext) {
        try {
            HttpServletRequest request = authContext.getRequest();
            if (request.getAttribute(ATTR_RECORDED) != null) {
                // Jahia runs the authentication twice for a request to the tools.
                return;
            }
            Object result = request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT);
            if (result instanceof String) {
                if (!LoginEngineAuthValveImpl.OK.equals(result)) {
                    record(request, METHOD_FORM, (String) result, request.getParameter("username"));
                }
            } else if (request.getHeader(AUTHORIZATION) != null && isGuest(authContext)) {
                record(request, schemeOf(request.getHeader(AUTHORIZATION)), REASON_CREDENTIALS_REJECTED, null);
            }
        } catch (RuntimeException e) {
            // The log must never break an authentication.
            LOGGER.warn("Cannot record a failed login in the security event log", e);
        }
    }

    private void record(HttpServletRequest request, String method, String reason, String claimedUser) {
        SecurityEvent.Builder event = SecurityEvent.builder(EVENT_LOGIN_FAILURE, EventNames.CATEGORY_AUTHENTICATION, EventNames.SOURCE_VALVE)
                .outcome(Outcome.FAILURE)
                .reason(reason)
                .sourceIp(ClientIpResolver.resolve(request, eventLog.settings()))
                .context(EventNames.CONTEXT_REQUEST)
                .detail("method", method);
        if (eventLog.settings().isLogFailedLoginName()) {
            // The name is what the client sent: nothing proves that the account exists.
            event.target(FieldCleaner.limit(claimedUser, MAX_NAME_LENGTH));
        }
        eventLog.record(event.build());
        request.setAttribute(ATTR_RECORDED, Boolean.TRUE);
    }

    private static boolean isGuest(AuthValveContext authContext) {
        return authContext.getSessionFactory() == null || CurrentUser.nameOf(authContext.getSessionFactory().getCurrentUser()) == null;
    }

    /** The name of the scheme of the header, such as basic or bearer. The credential is never read. */
    static String schemeOf(String header) {
        String trimmed = header.trim();
        int space = trimmed.indexOf(' ');
        String scheme = (space < 0 ? trimmed : trimmed.substring(0, space)).toLowerCase(Locale.ROOT);
        if (space < 0 || scheme.isEmpty() || scheme.length() > MAX_SCHEME_LENGTH || !scheme.chars().allMatch(c -> c >= 'a' && c <= 'z')) {
            return METHOD_OTHER;
        }
        return scheme;
    }

    @Override
    public boolean equals(Object obj) {
        return this == obj || (obj instanceof LoginFailureValve && super.equals(obj));
    }

    @Override
    public int hashCode() {
        return super.hashCode();
    }
}
