package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.community.securityeventlog.context.RequestContext;
import org.jahia.services.content.DefaultEventListener;
import org.jahia.services.content.JCREventIterator;
import org.jahia.services.content.JCRObservationManager;
import org.jahia.services.content.JCRSessionWrapper;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.Node;
import javax.jcr.RepositoryException;
import javax.jcr.Value;
import javax.jcr.observation.Event;
import javax.jcr.observation.EventIterator;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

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
    private static final String[] NODE_TYPES = {
        JcrEventMapper.TYPE_USER, JcrEventMapper.TYPE_GROUP, JcrEventMapper.TYPE_MEMBER, JcrEventMapper.TYPE_ACE,
        JcrEventMapper.TYPE_ACL, JcrEventMapper.TYPE_ROLE, JcrEventMapper.TYPE_EXTERNAL_PERMISSIONS,
        JcrEventMapper.TYPE_TOKEN
    };

    private SecurityEventLog eventLog;

    public JcrChangeListener() {
        setWorkspace(DEFAULT_WORKSPACE);
    }

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Override
    public int getEventTypes() {
        return Event.NODE_ADDED | Event.NODE_REMOVED | Event.PROPERTY_ADDED | Event.PROPERTY_CHANGED | Event.PROPERTY_REMOVED;
    }

    @Override
    public String[] getNodeTypes() {
        return NODE_TYPES.clone();
    }

    @Override
    public void onEvent(EventIterator events) {
        try {
            JCRSessionWrapper session = events instanceof JCREventIterator ? ((JCREventIterator) events).getSession() : null;
            String userId = null;
            List<ObservedChange> changes = new ArrayList<>();
            while (events.hasNext()) {
                Event event = events.nextEvent();
                if (userId == null) {
                    userId = event.getUserID();
                }
                ObservedChange change = observe(event);
                if (change != null) {
                    changes.add(change);
                }
            }
            for (MappedChange mapped : JcrEventMapper.map(changes)) {
                recordSafely(mapped, session, userId);
            }
        } catch (RepositoryException | RuntimeException e) {
            // A failure of the log must never fail the save of the change.
            LOGGER.warn("Cannot record the changes of a save in the security event log", e);
        }
    }

    private void recordSafely(MappedChange mapped, JCRSessionWrapper session, String userId) {
        try {
            recordChange(mapped, session, userId);
        } catch (RuntimeException e) {
            // The other events of the save are still recorded.
            LOGGER.warn("Cannot record a change of {} in the security event log", mapped.getNodePath(), e);
        }
    }

    private static ObservedChange observe(Event event) throws RepositoryException {
        List<String> nodeTypes = event instanceof JCRObservationManager.EventWrapper
                ? ((JCRObservationManager.EventWrapper) event).getNodeTypes() : null;
        switch (event.getType()) {
            case Event.NODE_ADDED:
                return new ObservedChange(ObservedChange.Action.NODE_ADDED, event.getPath(), nodeTypes);
            case Event.NODE_REMOVED:
                return new ObservedChange(ObservedChange.Action.NODE_REMOVED, event.getPath(), nodeTypes);
            case Event.PROPERTY_ADDED:
            case Event.PROPERTY_CHANGED:
            case Event.PROPERTY_REMOVED:
                return new ObservedChange(ObservedChange.Action.PROPERTY_CHANGED, event.getPath(), nodeTypes);
            default:
                return null;
        }
    }

    private void recordChange(MappedChange mapped, JCRSessionWrapper session, String userId) {
        SecurityEvent.Builder event = mapped.getEvent();
        if (isSystem(userId)) {
            // A system session hides the user: the user of the request, if any, is the best answer.
            event.detail("jcrSession", SYSTEM_USER);
            if (RequestContext.current() == null) {
                event.actor(SYSTEM_USER);
            }
        } else {
            event.actor(userId);
        }
        if (mapped.isNodeExists() && session != null) {
            addNodeDetail(mapped, session);
        }
        eventLog.recordEvent(event.build());
    }

    /** Reads what the name of the node does not tell: the roles of an entry, the state of a lock. */
    private static void addNodeDetail(MappedChange mapped, JCRSessionWrapper session) {
        try {
            if (mapped.getKind() == JcrEventMapper.Kind.ACE) {
                addRoles(mapped, session.getNode(mapped.getNodePath()));
            } else if (mapped.getKind() == JcrEventMapper.Kind.ACL) {
                addFlag(mapped, session.getNode(mapped.getNodePath()), "j:inherit", "inherit");
            } else if (isLockChange(mapped)) {
                addFlag(mapped, session.getNode(mapped.getNodePath()), "j:accountLocked", "locked");
            }
        } catch (RepositoryException | RuntimeException e) {
            // The event is recorded without the detail.
            LOGGER.debug("Cannot read the detail of {}", mapped.getNodePath(), e);
        }
    }

    private static void addRoles(MappedChange mapped, Node ace) throws RepositoryException {
        if (!ace.hasProperty("j:roles")) {
            return;
        }
        List<String> roles = new ArrayList<>();
        for (Value role : ace.getProperty("j:roles").getValues()) {
            roles.add(role.getString());
        }
        mapped.getEvent().detail("roles", String.join(",", roles));
    }

    /** Writes a boolean property of the node as a detail field, when the node has it. */
    private static void addFlag(MappedChange mapped, Node node, String property, String detailName) throws RepositoryException {
        if (node.hasProperty(property)) {
            mapped.getEvent().detail(detailName, Boolean.toString(node.getProperty(property).getBoolean()));
        }
    }

    private static boolean isLockChange(MappedChange mapped) {
        return mapped.getKind() == JcrEventMapper.Kind.USER && "USER_LOCK_CHANGED".equals(mapped.getEvent().build().getEventType());
    }

    static boolean isSystem(String userId) {
        return userId == null || userId.trim().isEmpty() || SYSTEM_USER.equals(userId.trim().toLowerCase(Locale.ROOT));
    }
}
