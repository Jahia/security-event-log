package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.SecurityEvent;

import java.util.Set;
import java.util.TreeSet;

/** A security event that a change of the repository gives, with the node to read for more detail. */
final class MappedChange {

    private final SecurityEvent.Builder event;
    private final JcrEventMapper.Kind kind;
    private final String nodePath;
    private final boolean nodeExists;

    MappedChange(SecurityEvent.Builder event, JcrEventMapper.Kind kind, String nodePath, boolean nodeExists) {
        this.event = event;
        this.kind = kind;
        this.nodePath = nodePath;
        this.nodeExists = nodeExists;
    }

    SecurityEvent.Builder getEvent() {
        return event;
    }

    JcrEventMapper.Kind getKind() {
        return kind;
    }

    /** @return the path of the node that changed */
    String getNodePath() {
        return nodePath;
    }

    /** @return false when the change removed the node */
    boolean isNodeExists() {
        return nodeExists;
    }

    /** Sets what the event changed. */
    MappedChange target(String target) {
        event.target(target);
        return this;
    }

    /** Names the properties that changed, in alphabetical order. The values are never recorded. */
    MappedChange properties(Set<String> properties) {
        event.detail("properties", String.join(",", new TreeSet<>(properties)));
        return this;
    }
}
