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
    private final String eventType;
    private boolean roleToVerify;
    private String nameClaim;

    MappedChange(SecurityEvent.Builder event, String eventType, JcrEventMapper.Kind kind, String nodePath, boolean nodeExists) {
        this.event = event;
        this.eventType = eventType;
        this.kind = kind;
        this.nodePath = nodePath;
        this.nodeExists = nodeExists;
    }

    /** @return the type of the event, as the line gives it */
    String getEventType() {
        return eventType;
    }

    /**
     * @return true when only a child node gives this update of a role: nothing in the save says that
     *         the node at {@link #getNodePath()} is a role, so the listener must check it
     */
    boolean isRoleToVerify() {
        return roleToVerify;
    }

    /** Asks the listener to check that the node is a role before it records the event. */
    MappedChange verifyRole() {
        roleToVerify = true;
        return this;
    }

    /**
     * @return what the name of the node says about its principal, or null when the name says nothing.
     *         Jahia applies the properties of the node and not its name, so the listener compares the two.
     */
    String getNameClaim() {
        return nameClaim;
    }

    /** Keeps what the name of the node says about its principal. */
    MappedChange nameClaim(String claim) {
        nameClaim = claim;
        return this;
    }

    /** Says that one save removed the node and added it again: the new node can hold other content. */
    MappedChange replaced() {
        event.detail(JcrEventMapper.DETAIL_REPLACED, "true");
        return this;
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
        event.detailList("properties", new TreeSet<>(properties));
        return this;
    }
}
