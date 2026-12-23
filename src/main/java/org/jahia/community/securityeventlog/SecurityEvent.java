package org.jahia.community.securityeventlog;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * One security event, as a collector reports it. An event never changes after it is built.
 * <p>
 * A field that the collector does not know stays null, and the log line leaves it out. No field may
 * hold a secret: no password, no token, no session identifier.
 */
public final class SecurityEvent {

    private final Instant timestamp;
    private final String eventType;
    private final String category;
    private final Outcome outcome;
    private final String actor;
    private final String effectiveUser;
    private final String target;
    private final String site;
    private final String path;
    private final String sourceIp;
    private final String source;
    private final String context;
    private final String reason;
    private final String sessionRef;
    private final Map<String, String> detail;

    private SecurityEvent(Builder builder) {
        this.timestamp = builder.timestamp;
        this.eventType = builder.eventType;
        this.category = builder.category;
        this.outcome = builder.outcome;
        this.actor = builder.actor;
        this.effectiveUser = builder.effectiveUser;
        this.target = builder.target;
        this.site = builder.site;
        this.path = builder.path;
        this.sourceIp = builder.sourceIp;
        this.source = builder.source;
        this.context = builder.context;
        this.reason = builder.reason;
        this.sessionRef = builder.sessionRef;
        this.detail = Collections.unmodifiableMap(new LinkedHashMap<>(builder.detail));
    }

    /**
     * @param eventType the name of the event, such as LOGIN_SUCCESS
     * @param category  the family of the event, such as authentication
     * @param source    the collector that saw the event, such as core or jcr
     * @return a builder for an event that succeeded, until {@link Builder#outcome} says otherwise
     */
    public static Builder builder(String eventType, String category, String source) {
        return new Builder(eventType, category, source);
    }

    /** @return a builder that starts with the values of this event */
    public Builder toBuilder() {
        Builder builder = new Builder(eventType, category, source);
        builder.timestamp = timestamp;
        builder.outcome = outcome;
        builder.actor = actor;
        builder.effectiveUser = effectiveUser;
        builder.target = target;
        builder.site = site;
        builder.path = path;
        builder.sourceIp = sourceIp;
        builder.context = context;
        builder.reason = reason;
        builder.sessionRef = sessionRef;
        builder.detail.putAll(detail);
        return builder;
    }

    /** @return the time of the action, or null when the recorder must set it */
    public Instant getTimestamp() {
        return timestamp;
    }

    public String getEventType() {
        return eventType;
    }

    public String getCategory() {
        return category;
    }

    public Outcome getOutcome() {
        return outcome;
    }

    /** @return the name of the user who did the action */
    public String getActor() {
        return actor;
    }

    /** @return the account that the request ran as, when it differs from the actor */
    public String getEffectiveUser() {
        return effectiveUser;
    }

    /** @return what the action changed or tried to reach: a user, a group, a module, a configuration */
    public String getTarget() {
        return target;
    }

    public String getSite() {
        return site;
    }

    public String getPath() {
        return path;
    }

    public String getSourceIp() {
        return sourceIp;
    }

    public String getSource() {
        return source;
    }

    /** @return "request" when the event was seen on the thread of an HTTP request, else "background" */
    public String getContext() {
        return context;
    }

    public String getReason() {
        return reason;
    }

    /** @return the hash of the HTTP session identifier, never the identifier */
    public String getSessionRef() {
        return sessionRef;
    }

    /** @return the other values of the event, in the order of their addition; never null */
    public Map<String, String> getDetail() {
        return detail;
    }

    /** Builds a {@link SecurityEvent}. */
    public static final class Builder {

        private final String eventType;
        private final String category;
        private final String source;
        private Instant timestamp;
        private Outcome outcome = Outcome.SUCCESS;
        private String actor;
        private String effectiveUser;
        private String target;
        private String site;
        private String path;
        private String sourceIp;
        private String context;
        private String reason;
        private String sessionRef;
        private final Map<String, String> detail = new LinkedHashMap<>();

        private Builder(String eventType, String category, String source) {
            this.eventType = eventType;
            this.category = category;
            this.source = source;
        }

        public Builder timestamp(Instant value) {
            this.timestamp = value;
            return this;
        }

        public Builder outcome(Outcome value) {
            this.outcome = value;
            return this;
        }

        public Builder actor(String value) {
            this.actor = value;
            return this;
        }

        public Builder effectiveUser(String value) {
            this.effectiveUser = value;
            return this;
        }

        public Builder target(String value) {
            this.target = value;
            return this;
        }

        public Builder site(String value) {
            this.site = value;
            return this;
        }

        public Builder path(String value) {
            this.path = value;
            return this;
        }

        public Builder sourceIp(String value) {
            this.sourceIp = value;
            return this;
        }

        public Builder context(String value) {
            this.context = value;
            return this;
        }

        public Builder reason(String value) {
            this.reason = value;
            return this;
        }

        public Builder sessionRef(String value) {
            this.sessionRef = value;
            return this;
        }

        /** Adds a value to the detail of the event. A null value is left out. */
        public Builder detail(String key, String value) {
            if (key != null && value != null) {
                detail.put(key, value);
            }
            return this;
        }

        public SecurityEvent build() {
            return new SecurityEvent(this);
        }
    }
}
