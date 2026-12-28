package org.jahia.community.securityeventlog.admin;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** What a save of the settings did. */
public final class SaveResult {

    private final boolean saved;
    private final List<String> changedKeys;
    private final List<SettingsError> errors;

    private SaveResult(boolean saved, List<String> changedKeys, List<SettingsError> errors) {
        this.saved = saved;
        this.changedKeys = Collections.unmodifiableList(new ArrayList<>(changedKeys));
        this.errors = Collections.unmodifiableList(new ArrayList<>(errors));
    }

    static SaveResult saved(List<String> changedKeys) {
        return new SaveResult(true, changedKeys, Collections.emptyList());
    }

    static SaveResult refused(List<SettingsError> errors) {
        return new SaveResult(false, Collections.emptyList(), errors);
    }

    static SaveResult failed() {
        return new SaveResult(false, Collections.emptyList(), Collections.emptyList());
    }

    /** @return true when the stored settings now hold each value of the update */
    public boolean isSaved() {
        return saved;
    }

    /** @return the keys whose value changed; empty when the update held the stored values */
    public List<String> getChangedKeys() {
        return changedKeys;
    }

    /** @return the values that the module refused; empty when the save failed for another reason */
    public List<SettingsError> getErrors() {
        return errors;
    }
}
