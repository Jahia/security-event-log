package org.jahia.community.securityeventlog.collect;

import org.apache.commons.codec.binary.Base64;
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
import java.nio.charset.Charset;
import java.util.Arrays;
import java.util.Locale;
import java.util.Set;

/**
 * Records the logins that fail. The Jahia core sends no event for them, so this valve sits first in
 * the authentication pipeline and reads the result when the other valves are done.
 * <p>
 * It never changes the result of the authentication. Of a credential it reads one thing only: the
 * user name of a Basic header, to know whether the request ends as that user. It never keeps or
 * writes a password, a token or a header.
 */
@Component(service = {}, immediate = true)
public final class LoginFailureValve extends BaseAuthValve {

    static final String EVENT_LOGIN_FAILURE = "LOGIN_FAILURE";
    static final String VALVE_ID = "securityEventLogLoginFailureValve";
    /** The request has an {@code Authorization} header and no user: nothing says that a valve read the header. */
    static final String REASON_NOT_AUTHENTICATED = "not_authenticated";
    static final String REASON_CREDENTIALS_REJECTED = "credentials_rejected";
    private static final String ATTR_RECORDED = LoginFailureValve.class.getName() + ".recorded";
    /** A longer name is cut: any client can send a failed login, and each one becomes a line. */
    private static final int MAX_NAME_LENGTH = 100;
    private static final Logger LOGGER = LoggerFactory.getLogger(LoginFailureValve.class);

    private static final String AUTHORIZATION = "Authorization";
    private static final String METHOD_FORM = "form";
    private static final String METHOD_BASIC = "basic";
    private static final String METHOD_OTHER = "other";
    /**
     * What the Basic valve of Jahia 8.2.3 tests, in this case and with the space, before it reads a
     * header: the credential then starts after six characters.
     */
    private static final String BASIC_PREFIX = "Basic ";
    private static final int BASIC_CREDENTIAL_START = 6;
    /** The Basic valve of Jahia leaves a name with this text to another valve. */
    private static final String IMPERSONATOR_MARK = " impersonator ";
    /** The schemes that the log names. The first word of another header can be a part of a credential. */
    private static final Set<String> KNOWN_SCHEMES = Set.of(METHOD_BASIC, "bearer", "digest", "negotiate", "ntlm", "apitoken");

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
            // One request can carry a form login and a header: the valves of Jahia read the two, so the module does too.
            Object result = request.getAttribute(LoginEngineAuthValveImpl.VALVE_RESULT);
            boolean formRead = result instanceof String;
            if (formRead && !LoginEngineAuthValveImpl.OK.equals(result)) {
                recordLoginFailure(request, METHOD_FORM, (String) result, request.getParameter("username"), null);
            }
            String header = request.getHeader(AUTHORIZATION);
            if (header != null) {
                recordHeaderFailure(request, header, userOf(authContext), formRead);
            }
        } catch (RuntimeException e) {
            // The log must never break an authentication. The valve cannot know what it missed: it counts one loss.
            eventLog.recordLoss();
            LOGGER.warn("Cannot record a failed login in the security event log: the event is counted as lost", e);
        }
    }

    /**
     * A header that the Basic valve of Jahia reads names a user. The login failed when the request
     * does not end as that user: also when a session gives the request another user, which the valves
     * after the Basic valve do. For another header, the module knows only whether the request ends
     * with a user. With no user, the line says so, and does not say that Jahia rejected a credential:
     * maybe no valve read the header. It does not say so after a form login, which already tells why
     * the request has a user or has none.
     *
     * @param user     the user of the request when the valves are done, or null for a guest
     * @param formRead true when the form valve of Jahia read a login in the same request
     */
    private void recordHeaderFailure(HttpServletRequest request, String header, String user, boolean formRead) {
        if (header.startsWith(BASIC_PREFIX)) {
            String claimedUser = basicUserOf(header);
            if (claimedUser == null || !claimedUser.contains(IMPERSONATOR_MARK)) {
                // A user directory can match a name in another case, and Jahia then gives the name of the directory.
                if (claimedUser == null || !claimedUser.equalsIgnoreCase(user)) {
                    recordLoginFailure(request, METHOD_BASIC, REASON_CREDENTIALS_REJECTED, claimedUser, user);
                }
                return;
            }
        }
        if (user == null && !formRead) {
            recordLoginFailure(request, schemeOf(header), REASON_NOT_AUTHENTICATED, null, null);
        }
    }

    /**
     * Reads the user name of a Basic header as the Basic valve of Jahia does: with the same decoder,
     * which skips the characters that are not Base64, and up to the first colon of the decoded
     * credential. The module makes no text of the password, and it clears the two byte arrays that it
     * makes. The header itself stays a text of the request, which the module cannot clear.
     *
     * @return the user name, or null when the header gives none
     */
    static String basicUserOf(String header) {
        byte[] encoded = null;
        byte[] decoded = null;
        try {
            encoded = header.substring(BASIC_CREDENTIAL_START).trim().getBytes(Charset.defaultCharset());
            decoded = new Base64().decode(encoded);
            int colon = 0;
            while (colon < decoded.length && decoded[colon] != ':') {
                colon++;
            }
            return colon == 0 || colon == decoded.length ? null : new String(decoded, 0, colon, Charset.defaultCharset());
        } catch (RuntimeException e) {
            // The decoder refused the text: the Basic valve of Jahia then reads no name either.
            return null;
        } finally {
            clear(encoded);
            clear(decoded);
        }
    }

    private static void clear(byte[] bytes) {
        if (bytes != null) {
            Arrays.fill(bytes, (byte) 0);
        }
    }

    /**
     * @param claimedUser the name that the client sent, or null when it is not known
     * @param actor       the user of the request, or null when it has none or when the context gives it
     */
    private void recordLoginFailure(HttpServletRequest request, String method, String reason, String claimedUser, String actor) {
        SecurityEvent.Builder event = SecurityEvent.builder(EVENT_LOGIN_FAILURE, EventNames.CATEGORY_AUTHENTICATION, EventNames.SOURCE_VALVE)
                .outcome(Outcome.FAILURE)
                .reason(reason)
                .actor(actor)
                .sourceIp(ClientIpResolver.resolveSafely(request, eventLog.settings()))
                .context(EventNames.CONTEXT_REQUEST)
                .detail("method", method);
        if (claimedUser != null && eventLog.settings().isLogFailedLoginName()) {
            // The name is what the client sent: nothing proves that the account exists.
            String name = FieldCleaner.cut(claimedUser, MAX_NAME_LENGTH);
            event.target(name);
            if (name.length() != claimedUser.length()) {
                event.truncated("target");
            }
        }
        eventLog.recordEvent(event.build());
        request.setAttribute(ATTR_RECORDED, Boolean.TRUE);
    }

    /** @return the name of the user of the request, or null for a guest */
    private static String userOf(AuthValveContext authContext) {
        return authContext.getSessionFactory() == null ? null : CurrentUser.nameOf(authContext.getSessionFactory().getCurrentUser());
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
