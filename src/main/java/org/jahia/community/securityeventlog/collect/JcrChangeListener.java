package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.services.content.DefaultEventListener;
import org.jahia.services.content.JCREventIterator;
import org.jahia.services.content.JCRObservationManager;
import org.jahia.services.content.JCRSessionWrapper;
import org.jahia.services.content.JCRTemplate;
import org.jahia.services.content.nodetypes.NodeTypeRegistry;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.RepositoryException;
import javax.jcr.nodetype.NoSuchNodeTypeException;
import javax.jcr.observation.Event;
import javax.jcr.observation.EventIterator;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.BiPredicate;

/**
 * Records the changes of users, groups, memberships, roles, access control entries and personal API
 * tokens. Jahia stores all of them in the content repository, and calls this listener on the thread
 * that saves a change.
 * <p>
 * The listener watches the default workspace only. Jahia copies users and groups to the live
 * workspace by itself, and a second listener would record each change twice.
 */
@Component(service = DefaultEventListener.class, immediate = true)
public class JcrChangeListener extends DefaultEventListener {

    private static final Logger LOGGER = LoggerFactory.getLogger(JcrChangeListener.class);
    private static final String DEFAULT_WORKSPACE = "default";
    private static final String SYSTEM_USER = "system";
    /**
     * The id that Jahia gives to the user of a system session, with its two spaces: the value of
     * {@code JahiaLoginModule.SYSTEM}. A unit test compares the two.
     */
    static final String SYSTEM_SESSION_ID = " system ";
    /** The key that the repository puts in the information of a move, only for a new order of the nodes. */
    private static final String INFO_NEW_ORDER = "srcChildRelPath";
    /** The module could not check that the node of a role update is a role. */
    static final String DETAIL_ROLE_VERIFIED = "roleVerified";
    private static final String[] NODE_TYPES = {
        JcrEventMapper.TYPE_USER, JcrEventMapper.TYPE_GROUP, JcrEventMapper.TYPE_MEMBER, JcrEventMapper.TYPE_ACE,
        JcrEventMapper.TYPE_EXTERNAL_ACE, JcrEventMapper.TYPE_ACL, JcrEventMapper.TYPE_ROLE,
        JcrEventMapper.TYPE_EXTERNAL_PERMISSIONS, JcrEventMapper.TYPE_TOKEN
    };

    private SecurityEventLog eventLog;
    private LossCounter losses;
    private BiPredicate<String, String> typeTest = JcrChangeListener::isRegisteredSubtype;
    private NodeReader.UserNodeTest userNodeTest = JcrChangeListener::isUserNode;

    public JcrChangeListener() {
        setWorkspace(DEFAULT_WORKSPACE);
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    /**
     * @param typeTest says whether the first node type is the second one or extends it. A unit test
     *                 sets it, because the node type registry of Jahia does not run there.
     */
    void setTypeTest(BiPredicate<String, String> typeTest) {
        this.typeTest = typeTest;
    }

    /** @param userNodeTest answers with the rights of the system. A unit test sets it: no repository runs there. */
    void setUserNodeTest(NodeReader.UserNodeTest userNodeTest) {
        this.userNodeTest = userNodeTest;
    }

    /** Reads only the type of the node, so nothing that the user cannot read goes in the line. */
    private static boolean isUserNode(String path) throws RepositoryException {
        return JCRTemplate.getInstance().doExecuteWithSystemSessionAsUser(null, DEFAULT_WORKSPACE, null,
                session -> session.getNode(path).isNodeType(JcrEventMapper.TYPE_USER));
    }

    @Override
    public int getEventTypes() {
        // A move tells a new order of the nodes from a node that a save removed and added again.
        return Event.NODE_ADDED | Event.NODE_REMOVED | Event.NODE_MOVED
                | Event.PROPERTY_ADDED | Event.PROPERTY_CHANGED | Event.PROPERTY_REMOVED;
    }

    @Override
    public String[] getNodeTypes() {
        return NODE_TYPES.clone();
    }

    /**
     * A failure of the log must never fail the save of the change. Each change that cannot be read
     * or recorded is counted as lost, and the other changes of the save are still recorded.
     */
    @Override
    public void onEvent(EventIterator events) {
        try {
            JCRSessionWrapper session = events instanceof JCREventIterator ? ((JCREventIterator) events).getSession() : null;
            List<ObservedChange> changes = new ArrayList<>();
            NodeReader reader = new NodeReader(session, userNodeTest);
            String userId = readChanges(events, changes, reader.isSystemSession());
            reader.keepRemovedUsers(changes);
            for (MappedChange mapped : mapSafely(changes)) {
                recordSafely(mapped, reader, userId);
            }
        } catch (RuntimeException | LinkageError e) {
            losses.lose("the changes of a save", e);
        }
    }

    /**
     * @param changes       receives the changes that could be read
     * @param systemSession true when the session that saved the changes has the rights of the system
     * @return the id of the user of the session that saved the changes
     */
    private String readChanges(EventIterator events, List<ObservedChange> changes, boolean systemSession) {
        String userId = null;
        for (Event event = nextOf(events); event != null; event = nextOf(events)) {
            try {
                if (userId == null) {
                    userId = event.getUserID();
                }
                ObservedChange change = observe(event);
                boolean ofJahia = systemSession || isSystemId(userId);
                if (change != null && !(ofJahia && JcrEventMapper.isSignInProperty(change))) {
                    changes.add(change);
                }
            } catch (RepositoryException | RuntimeException | LinkageError e) {
                losses.lose("a change of a save", e);
            }
        }
        return userId;
    }

    /** @return the next change, or null when there is none or when the repository cannot give it */
    private Event nextOf(EventIterator events) {
        try {
            return events.hasNext() ? events.nextEvent() : null;
        } catch (RuntimeException | LinkageError e) {
            // The changes that the module already read are still recorded.
            losses.lose("the other changes of a save", e);
            return null;
        }
    }

    private List<MappedChange> mapSafely(List<ObservedChange> changes) {
        try {
            return JcrEventMapper.map(changes);
        } catch (RuntimeException | LinkageError e) {
            // The module cannot know how many events the changes would give: it counts each change.
            for (int i = 1; i < changes.size(); i++) {
                losses.count();
            }
            losses.lose("the " + changes.size() + " changes of a save", e);
            return List.of();
        }
    }

    private void recordSafely(MappedChange mapped, NodeReader reader, String userId) {
        try {
            if (mapped.isRoleToVerify()) {
                NodeReader.RoleCheck role = reader.checkRole(mapped.getNodePath());
                if (role == NodeReader.RoleCheck.NOT_A_ROLE) {
                    LOGGER.debug("The node {} has external permissions below it and is not a role: no event", mapped.getNodePath());
                    return;
                }
                if (role == NodeReader.RoleCheck.UNKNOWN) {
                    // The check gave no answer: a line too many is better than a missing one, and the line says so.
                    mapped.getEvent().detail(DETAIL_ROLE_VERIFIED, "false");
                }
            }
            recordChange(mapped, reader, userId);
        } catch (RuntimeException | LinkageError e) {
            // The other events of the save are still recorded.
            losses.lose("a change of " + mapped.getNodePath(), e);
        }
    }

    private ObservedChange observe(Event event) throws RepositoryException {
        ObservedChange.Action action = actionOf(event);
        if (action == null) {
            return null;
        }
        List<String> nodeTypes = event instanceof JCRObservationManager.EventWrapper
                ? ((JCRObservationManager.EventWrapper) event).getNodeTypes() : null;
        if (nodeTypes == null || nodeTypes.isEmpty()) {
            // Jahia sends the listener only the nodes of its types: this change is about security, and nothing says what it is.
            throw new IllegalStateException("The repository gave no node type for a change");
        }
        List<String> types = withWatchedTypes(nodeTypes);
        if (JcrEventMapper.kindOf(types) == null && !types.contains(JcrEventMapper.TYPE_EXTERNAL_PERMISSIONS)) {
            // Jahia sends only the nodes of the watched types: the module cannot tell which one this node is.
            throw new IllegalStateException("The module knows no watched type for the node types " + nodeTypes);
        }
        return new ObservedChange(action, event.getPath(), types);
    }

    private static ObservedChange.Action actionOf(Event event) throws RepositoryException {
        switch (event.getType()) {
            case Event.NODE_ADDED:
                return ObservedChange.Action.NODE_ADDED;
            case Event.NODE_REMOVED:
                return ObservedChange.Action.NODE_REMOVED;
            case Event.PROPERTY_ADDED:
            case Event.PROPERTY_CHANGED:
            case Event.PROPERTY_REMOVED:
                return ObservedChange.Action.PROPERTY_CHANGED;
            case Event.NODE_MOVED:
                // A move to another path already gives a removal and an addition: only a new order counts.
                return isNewOrder(event) ? ObservedChange.Action.NODE_REORDERED : null;
            default:
                return null;
        }
    }

    /** @return true for a move that only gives the node a new place among its siblings */
    private static boolean isNewOrder(Event event) throws RepositoryException {
        Map<?, ?> info = event.getInfo();
        return info != null && info.containsKey(INFO_NEW_ORDER);
    }

    /**
     * Jahia sends a change of a node whose type extends a watched type, but the change names only
     * the primary type and the mixin types of the node. This method adds the watched types that
     * those types extend, so a role of a type of a module is still a role.
     */
    private List<String> withWatchedTypes(List<String> nodeTypes) {
        for (String watched : NODE_TYPES) {
            if (nodeTypes.contains(watched)) {
                return nodeTypes;
            }
        }
        List<String> types = new ArrayList<>(nodeTypes);
        for (String watched : NODE_TYPES) {
            if (nodeTypes.stream().anyMatch(type -> typeTest.test(type, watched))) {
                types.add(watched);
            }
        }
        return types;
    }

    private static boolean isRegisteredSubtype(String type, String supertype) {
        try {
            return NodeTypeRegistry.getInstance().getNodeType(type).isNodeType(supertype);
        } catch (NoSuchNodeTypeException e) {
            LOGGER.debug("The node type {} is not registered", type, e);
            return false;
        }
    }

    private void recordChange(MappedChange mapped, NodeReader reader, String userId) {
        SecurityEvent.Builder event = mapped.getEvent();
        boolean systemId = isSystemId(userId);
        if (systemId || reader.isSystemSession()) {
            event.detail("jcrSession", SYSTEM_USER);
        }
        if (!systemId) {
            // A system session that code opens for a user still names that user.
            event.actor(userId);
        } else if (RequestContext.current() == null) {
            // A system session hides the user: the user of the request, if any, is the best answer.
            event.actor(SYSTEM_USER);
        }
        reader.addDetail(mapped);
        eventLog.recordEvent(event.build());
    }

    /**
     * The test is exact. A user can have a name that looks like the id of the system, for example
     * {@code System}: the events of that user must keep that name.
     *
     * @return true for the id of a session that names no user
     */
    static boolean isSystemId(String userId) {
        return userId == null || userId.isBlank() || userId.startsWith(SYSTEM_SESSION_ID);
    }
}
