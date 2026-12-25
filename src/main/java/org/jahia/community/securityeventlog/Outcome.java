package org.jahia.community.securityeventlog;

import java.util.Locale;

/** The result of the action that an event reports. */
public enum Outcome {
    /** The action was done. */
    SUCCESS,
    /** The action was tried and it failed. */
    FAILURE,
    /** The action was refused. */
    DENIED,
    /** The module that sent the event gave a result that this module does not know. */
    UNKNOWN;

    /** @return the text of the outcome in a log line */
    public String text() {
        return name().toLowerCase(Locale.ROOT);
    }

    /**
     * @param text the text of an outcome, in any case, possibly null
     * @return the outcome, or null when the text names none
     */
    public static Outcome parse(String text) {
        if (text == null) {
            return null;
        }
        for (Outcome outcome : values()) {
            if (outcome.name().equalsIgnoreCase(text.trim())) {
                return outcome;
            }
        }
        return null;
    }
}
