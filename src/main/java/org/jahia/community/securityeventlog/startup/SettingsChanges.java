package org.jahia.community.securityeventlog.startup;

import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.TreeSet;
import java.util.stream.Collectors;

/** The names of the settings that differ between two starts, in alphabetical order. Immutable. */
final class SettingsChanges {

    private final List<String> added;
    private final List<String> changed;
    private final List<String> removed;

    SettingsChanges(Collection<String> added, Collection<String> changed, Collection<String> removed) {
        this.added = sorted(added);
        this.changed = sorted(changed);
        this.removed = sorted(removed);
    }

    private static List<String> sorted(Collection<String> names) {
        return Collections.unmodifiableList(new TreeSet<>(names).stream().collect(Collectors.toList()));
    }

    boolean isEmpty() {
        return added.isEmpty() && changed.isEmpty() && removed.isEmpty();
    }

    List<String> getAdded() {
        return added;
    }

    List<String> getChanged() {
        return changed;
    }

    List<String> getRemoved() {
        return removed;
    }
}
