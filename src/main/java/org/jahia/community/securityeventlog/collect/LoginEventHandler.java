package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.context.ClientIpResolver;
import org.jahia.community.securityeventlog.context.SessionRef;
import org.jahia.params.valves.AuthValveContext;
import org.jahia.services.usermanager.JahiaUser;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.osgi.service.event.Event;
import org.osgi.service.event.EventConstants;
import org.osgi.service.event.EventHandler;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.util.function.Supplier;

/**
 * Records the logins and the logouts that the Jahia core announces. The core sends both events on
 * the thread of the request, before the request ends.
 * <p>
 * Any bundle can post on the two topics, and nothing tells its event from an event of the core. The
 * source "core" of a line therefore names the topic, and does not prove who posted the event.
 */
@Component(service = EventHandler.class, immediate = true, property = {
        EventConstants.EVENT_TOPIC + "=" + LoginEventHandler.TOPIC_LOGIN,
        EventConstants.EVENT_TOPIC + "=" + LoginEventHandler.TOPIC_LOGOUT})
public class LoginEventHandler implements EventHandler {

    static final String TOPIC_LOGIN = "org/jahia/usersgroups/login/LOGIN";
    static final String TOPIC_LOGOUT = "org/jahia/usersgroups/login/LOGOUT";
    static final String EVENT_LOGIN = "LOGIN_SUCCESS";
    static final String EVENT_LOGOUT = "LOGOUT";
    private static final Logger LOGGER = LoggerFactory.getLogger(LoginEventHandler.class);

    private SecurityEventLog eventLog;
    private LossCounter losses;
    private Supplier<String> currentUser = CurrentUser::name;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    /** For the tests. */
    void setCurrentUser(Supplier<String> currentUser) {
        this.currentUser = currentUser;
    }

    /**
     * The event admin service catches an exception of a handler and goes on: the login works, and
     * nothing would tell that its event is missing. So this handler catches the exception itself and
     * counts the event as lost.
     */
    @Override
    public void handleEvent(Event event) {
        try {
            if (TOPIC_LOGIN.equals(event.getTopic())) {
                recordLogin(event);
            } else if (TOPIC_LOGOUT.equals(event.getTopic())) {
                recordLogout(event);
            }
        } catch (RuntimeException | LinkageError e) {
            losses.lose("a login or a logout", e);
        }
    }

    private void recordLogin(Event event) {
        Object user = event.getProperty("user");
        if (!(user instanceof JahiaUser)) {
            // The core always gives the user. This login has no name to record, so the module counts it.
            LOGGER.warn("An event on the login topic has no Jahia user: the event is counted as lost");
            losses.count();
            return;
        }
        JahiaUser jahiaUser = (JahiaUser) user;
        Object authContext = event.getProperty("authContext");
        HttpServletRequest request = authContext instanceof AuthValveContext ? ((AuthValveContext) authContext).getRequest() : null;
        Object origin = event.getProperty("source");
        SecurityEvent.Builder builder = newEvent(EVENT_LOGIN, request)
                .actor(jahiaUser.getUsername())
                .site(jahiaUser.getRealm())
                .detail("provider", jahiaUser.getProviderName())
                .detail("via", origin == null ? null : origin.getClass().getSimpleName());
        eventLog.recordEvent(builder.build());
    }

    private void recordLogout(Event event) {
        Object request = event.getProperty("request");
        HttpServletRequest httpRequest = request instanceof HttpServletRequest ? (HttpServletRequest) request : null;
        eventLog.recordEvent(newEvent(EVENT_LOGOUT, httpRequest).actor(userOf(httpRequest)).build());
    }

    /**
     * The event admin service can call this handler from another thread than the one of the request, so
     * the user of the thread is not enough: the session still holds the user when the event is sent.
     */
    private String userOf(HttpServletRequest request) {
        HttpSession session = request == null ? null : request.getSession(false);
        if (session != null) {
            try {
                String user = CurrentUser.nameOfAttribute(session.getAttribute(CurrentUser.ATTR_USER));
                if (user != null) {
                    return user;
                }
            } catch (IllegalStateException e) {
                // The session is already invalid: use the user of the thread.
            }
        }
        return currentUser.get();
    }

    private SecurityEvent.Builder newEvent(String eventType, HttpServletRequest request) {
        SecurityEvent.Builder builder = SecurityEvent.builder(eventType, EventNames.CATEGORY_AUTHENTICATION, EventNames.SOURCE_CORE);
        if (request != null) {
            builder.sourceIp(ClientIpResolver.resolveSafely(request, eventLog.settings()))
                    .sessionRef(SessionRef.of(request))
                    .context(EventNames.CONTEXT_REQUEST);
        }
        return builder;
    }
}
