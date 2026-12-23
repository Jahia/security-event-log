package org.jahia.community.securityeventlog.context;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;

import java.time.Instant;

/** Completes an event with what the request of the current thread tells. */
public final class EventEnricher {

    private EventEnricher() {
        // static helpers only
    }

    /**
     * @param event   the event of a collector
     * @param context the context of the current thread, or null outside a request
     * @param now     the time to use when the event has none
     * @return a new event with a time and a context, and with the client address, the user and the
     *         real user of an elevated request when the event did not have them
     */
    public static SecurityEvent enrich(SecurityEvent event, RequestContext context, Instant now) {
        SecurityEvent.Builder builder = event.toBuilder();
        if (event.getTimestamp() == null) {
            builder.timestamp(now);
        }
        if (event.getContext() == null) {
            builder.context(context == null ? EventNames.CONTEXT_BACKGROUND : EventNames.CONTEXT_REQUEST);
        }
        String actor = event.getActor();
        if (context != null) {
            if (event.getSourceIp() == null) {
                builder.sourceIp(context.getClientIp());
            }
            if (actor == null) {
                actor = context.getUser();
                builder.actor(actor);
            }
        }
        SudoIdentity sudo = SudoIdentity.of(context == null ? null : context.getRequest());
        if (sudo != null && event.getEffectiveUser() == null && (actor == null || actor.equals(sudo.getTargetUser()))) {
            builder.actor(sudo.getRealUser()).effectiveUser(sudo.getTargetUser());
        }
        return builder.build();
    }
}
