package org.jahia.community.securityeventlog.startup;

import org.jahia.community.securityeventlog.json.FieldCleaner;

import java.util.ArrayList;
import java.util.Arrays;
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

    /**
     * Cuts the names in parts, so that one line of the log can hold each part with no name cut out.
     *
     * @return at least one part when there is a change
     */
    List<SettingsChanges> parts() {
        List<SettingsChanges> parts = new ArrayList<>();
        PartBuilder part = new PartBuilder();
        for (int list = 0; list < PartBuilder.LISTS; list++) {
            for (String name : Arrays.asList(added, changed, removed).get(list)) {
                if (!part.hasRoomFor(name)) {
                    parts.add(part.build());
                    part = new PartBuilder();
                }
                part.add(list, name);
            }
        }
        if (part.items > 0) {
            parts.add(part.build());
        }
        return parts;
    }

    /** Collects names up to the limits of one list of a line. */
    private static final class PartBuilder {

        private static final int LISTS = 3;
        private final List<List<String>> names = Arrays.asList(new ArrayList<>(), new ArrayList<>(), new ArrayList<>());
        private int items;
        private int length;

        private static int lengthOf(String name) {
            return FieldCleaner.lengthInLine(FieldCleaner.cutForLine(name));
        }

        private boolean hasRoomFor(String name) {
            return items < FieldCleaner.MAX_LIST_ITEMS && length + lengthOf(name) <= FieldCleaner.MAX_LIST_LENGTH;
        }

        private void add(int list, String name) {
            names.get(list).add(name);
            items++;
            length += lengthOf(name);
        }

        private SettingsChanges build() {
            return new SettingsChanges(names.get(0), names.get(1), names.get(2));
        }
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
