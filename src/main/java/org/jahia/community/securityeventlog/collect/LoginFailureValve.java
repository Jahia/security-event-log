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
import java.util.Set;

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
    /** The schemes that the log names. The first word of another header can be a part of a credential. */
    private static final Set<String> KNOWN_SCHEMES = Set.of("basic", "bearer", "digest", "negotiate", "ntlm", "apitoken");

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
                    recordLoginFailure(request, METHOD_FORM, (String) result, request.getParameter("username"));
                }
            } else if (request.getHeader(AUTHORIZATION) != null && isGuest(authContext)) {
                recordLoginFailure(request, schemeOf(request.getHeader(AUTHORIZATION)), REASON_CREDENTIALS_REJECTED, null);
            }
        } catch (RuntimeException e) {
            // The log must never break an authentication.
            LOGGER.warn("Cannot record a failed login in the security event log", e);
        }
    }

    private void recordLoginFailure(HttpServletRequest request, String method, String reason, String claimedUser) {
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
        eventLog.recordEvent(event.build());
        request.setAttribute(ATTR_RECORDED, Boolean.TRUE);
    }

    private static boolean isGuest(AuthValveContext authContext) {
        return authContext.getSessionFactory() == null || CurrentUser.nameOf(authContext.getSessionFactory().getCurrentUser()) == null;
    }

    /**
     * @return the name of the scheme of the header when it is one of {@link #KNOWN_SCHEMES}, else
     *         "other": no other part of the header ever goes to the log
     */
    static String schemeOf(String header) {
        String trimmed = header.trim();
        int space = trimmed.indexOf(' ');
        if (space < 0) {
            return METHOD_OTHER;
        }
        String scheme = trimmed.substring(0, space).toLowerCase(Locale.ROOT);
        return KNOWN_SCHEMES.contains(scheme) ? scheme : METHOD_OTHER;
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
