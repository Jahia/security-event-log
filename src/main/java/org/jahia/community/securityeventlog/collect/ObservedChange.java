package org.jahia.community.securityeventlog.collect;

import java.util.Collections;
import java.util.List;

/** One change that the content repository reports: a node or a property that is added, changed or removed. */
final class ObservedChange {

    /** What happened to the item of a change. */
    enum Action {
        NODE_ADDED, NODE_REMOVED, PROPERTY_CHANGED,
        /**
         * The node has a new place among its siblings. The repository also reports a removal and an
         * addition of the node, at the same path, for such a change.
         */
        NODE_REORDERED
    }

    private final Action action;
    private final String path;
    private final List<String> nodeTypes;

    /**
     * @param action    what happened
     * @param path      the path of the node, or the path of the property
     * @param nodeTypes the types of the node of the change: for a property, the types of its node
     */
    ObservedChange(Action action, String path, List<String> nodeTypes) {
        this.action = action;
        this.path = path;
        this.nodeTypes = nodeTypes == null ? Collections.emptyList() : nodeTypes;
    }

    Action getAction() {
        return action;
    }

    String getPath() {
        return path;
    }

    List<String> getNodeTypes() {
        return nodeTypes;
    }
}
