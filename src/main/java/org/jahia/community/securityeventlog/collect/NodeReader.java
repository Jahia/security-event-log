package org.jahia.community.securityeventlog.collect;

import org.jahia.services.content.JCRSessionWrapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jcr.Node;
import javax.jcr.PathNotFoundException;
import javax.jcr.RepositoryException;
import javax.jcr.Value;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Reads, in the session of one save, what the changes of the save do not tell: the principal that
 * Jahia applies for an entry or a member, the roles of an entry, the state of a lock, and the place
 * of a node.
 * <p>
 * Jahia applies the properties of a node, and never its name. A user who can write a node can give
 * it any name, so the line gives what the properties say.
 */
final class NodeReader {

    /** The name of the node and its properties name different principals. */
    static final String DETAIL_NAME_MISMATCH = "nameMismatch";
    /**
     * The node is below the node of a user. Each user can write there, so such a node is no group,
     * user or role that Jahia uses.
     */
    static final String DETAIL_INSIDE_USER_NODE = "insideUserNode";

    /** The module could not read the principal of a node that exists: the line gives what the name says. */
    static final String DETAIL_PRINCIPAL_VERIFIED = "principalVerified";

    /** The module could not read a parent node: it does not know whether the node is below a user node. */
    static final String DETAIL_PLACE_VERIFIED = "placeVerified";

    private static final Logger LOGGER = LoggerFactory.getLogger(NodeReader.class);
    private static final String TRUE = "true";
    private static final String PROP_PRINCIPAL = "j:principal";
    private static final String PROP_ACE_TYPE = "j:aceType";
    private static final String PROP_ROLES = "j:roles";
    /** An entry and a list are below a user node in normal use: they get no mark. An API token has its own check. */
    private static final Set<JcrEventMapper.Kind> KINDS_WITH_A_PLACE = EnumSet.of(JcrEventMapper.Kind.USER,
            JcrEventMapper.Kind.GROUP, JcrEventMapper.Kind.MEMBER, JcrEventMapper.Kind.ROLE);
    private static final Set<JcrEventMapper.Kind> KINDS_WITH_A_PRINCIPAL = EnumSet.of(JcrEventMapper.Kind.ACE,
            JcrEventMapper.Kind.MEMBER);
    private static final String USER_PREFIX = "u";
    private static final String GROUP_PREFIX = "g";

    private final JCRSessionWrapper session;
    private final UserNodeTest userNodeTest;
    private final Map<String, UserCheck> userNodes = new HashMap<>();

    /**
     * @param session      the session that saved the changes, or null when Jahia gives none
     * @param userNodeTest answers for a folder that the session cannot read: a user who changes their
     *                     own node often cannot read the folders above it
     */
    NodeReader(JCRSessionWrapper session, UserNodeTest userNodeTest) {
        this.session = session;
        this.userNodeTest = userNodeTest;
    }

    /** Remembers the user nodes that the save removed: nothing else tells what these nodes were. */
    void keepRemovedUsers(List<ObservedChange> changes) {
        for (ObservedChange change : changes) {
            if (change.getAction() == ObservedChange.Action.NODE_REMOVED
                    && JcrEventMapper.kindOf(change.getNodeTypes()) == JcrEventMapper.Kind.USER) {
                userNodes.put(change.getPath(), UserCheck.USER);
            }
        }
    }

    boolean isSystemSession() {
        return session != null && session.isSystem();
    }

    /** The answer to the question "is this node a role?". */
    enum RoleCheck {
        ROLE, NOT_A_ROLE,
        /**
         * The session cannot tell: the repository says "not found" for a node that is gone, and also
         * for a node that the session cannot read.
         */
        UNKNOWN
    }

    RoleCheck checkRole(String path) {
        if (session == null) {
            return RoleCheck.UNKNOWN;
        }
        try {
            return session.getNode(path).isNodeType(JcrEventMapper.TYPE_ROLE) ? RoleCheck.ROLE : RoleCheck.NOT_A_ROLE;
        } catch (RepositoryException | RuntimeException e) {
            LOGGER.debug("Cannot check that {} is a role", path, e);
            return RoleCheck.UNKNOWN;
        }
    }

    /** Tells whether a node is the node of a user, with the rights of the system. */
    @FunctionalInterface
    interface UserNodeTest {

        /**
         * @param path the path of a node
         * @return true when the node is the node of a user
         * @throws javax.jcr.PathNotFoundException when no node has this path
         * @throws RepositoryException             when the repository gives no answer
         */
        boolean isUserNode(String path) throws RepositoryException;
    }

    /** The answer to the question "is this node the node of a user?". */
    private enum UserCheck {
        USER, NOT_A_USER,
        /** No node has this path any more. */
        GONE,
        UNKNOWN;

        /** @return true when the answer is certain: a folder that is gone tells it for a node that is gone too */
        boolean isKnown(MappedChange mapped) {
            return this == USER || this == NOT_A_USER || (this == GONE && !mapped.isNodeExists());
        }
    }

    /** Adds to the event what the session can read, and says what it could not confirm. */
    void addDetail(MappedChange mapped) {
        if (mapped.getKind() == JcrEventMapper.Kind.TOKEN) {
            addOwner(mapped);
        } else if (KINDS_WITH_A_PLACE.contains(mapped.getKind())) {
            addPlace(mapped);
        }
        if (session != null && mapped.isNodeExists()) {
            try {
                addNodeDetail(mapped, session.getNode(mapped.getNodePath()));
                return;
            } catch (RepositoryException | RuntimeException e) {
                // The event is recorded without the detail.
                LOGGER.debug("Cannot read the detail of {}", mapped.getNodePath(), e);
            }
        }
        if (KINDS_WITH_A_PRINCIPAL.contains(mapped.getKind())) {
            // The line gives what the name of the node says: it must say that nothing confirms it.
            markUnverified(mapped);
        }
    }

    private void addNodeDetail(MappedChange mapped, Node node) throws RepositoryException {
        switch (mapped.getKind()) {
            case ACE:
                addEntry(mapped, node);
                break;
            case ACL:
                // A list with no property inherits.
                addFlag(mapped, node, "j:inherit", "inherit", true);
                break;
            case MEMBER:
                addMember(mapped, node);
                break;
            case USER:
                if ("USER_LOCK_CHANGED".equals(mapped.getEventType())) {
                    // A user with no property is not locked.
                    addFlag(mapped, node, "j:accountLocked", "locked", false);
                }
                break;
            default:
                break;
        }
    }

    /** Gives the principal and the type that Jahia applies for the entry, and its roles. */
    private static void addEntry(MappedChange mapped, Node ace) throws RepositoryException {
        if (ace.hasProperty(PROP_ROLES)) {
            List<String> roles = new ArrayList<>();
            for (Value role : ace.getProperty(PROP_ROLES).getValues()) {
                roles.add(role.getString());
            }
            mapped.getEvent().detailList("roles", roles);
        }
        if (!ace.hasProperty(PROP_PRINCIPAL)) {
            markUnverified(mapped);
            return;
        }
        String principal = ace.getProperty(PROP_PRINCIPAL).getString();
        String aceType = ace.hasProperty(PROP_ACE_TYPE) ? ace.getProperty(PROP_ACE_TYPE).getString() : null;
        int colon = principal.indexOf(':');
        String prefix = colon < 0 ? "" : principal.substring(0, colon);
        mapped.getEvent().target(principal.substring(colon + 1))
                .detail(JcrEventMapper.DETAIL_PRINCIPAL_TYPE, principalTypeOf(prefix));
        if (aceType != null) {
            mapped.getEvent().detail(JcrEventMapper.DETAIL_ACE_TYPE, aceType);
        }
        String claim = mapped.getNameClaim();
        if (claim != null && !claim.equals(JcrEventMapper.aceClaim(aceType, principal))) {
            mapped.getEvent().detail(DETAIL_NAME_MISMATCH, TRUE);
        }
    }

    private static void markUnverified(MappedChange mapped) {
        mapped.getEvent().detail(DETAIL_PRINCIPAL_VERIFIED, Boolean.FALSE.toString());
    }

    private static String principalTypeOf(String prefix) {
        if (USER_PREFIX.equals(prefix)) {
            return JcrEventMapper.PRINCIPAL_USER;
        }
        return GROUP_PREFIX.equals(prefix) ? JcrEventMapper.PRINCIPAL_GROUP : prefix;
    }

    /** Gives the user or the group that the reference of the member node names. */
    private static void addMember(MappedChange mapped, Node member) throws RepositoryException {
        if (!member.hasProperty(JcrEventMapper.PROP_MEMBER)) {
            markUnverified(mapped);
            return;
        }
        String principalPath = member.getProperty(JcrEventMapper.PROP_MEMBER).getNode().getPath();
        mapped.getEvent().detail(JcrEventMapper.DETAIL_MEMBER, principalPath)
                .detail(JcrEventMapper.DETAIL_MEMBER_NAME, JcrEventMapper.nameOf(principalPath));
        // Jahia puts a member node at the path of its principal: another path is not the work of Jahia.
        if (!principalPath.equals(mapped.getNameClaim())) {
            // The line that records the removal of the node can give only this path.
            mapped.getEvent().detail(JcrEventMapper.DETAIL_MEMBER_NODE, mapped.getNameClaim()).detail(DETAIL_NAME_MISMATCH, TRUE);
        }
    }

    /**
     * Writes a boolean property of the node as a detail field.
     *
     * @param whenAbsent the state of a node that does not have the property, for example after a save removed it
     */
    private static void addFlag(MappedChange mapped, Node node, String property, String detailName, boolean whenAbsent)
            throws RepositoryException {
        boolean value = node.hasProperty(property) ? node.getProperty(property).getBoolean() : whenAbsent;
        mapped.getEvent().detail(detailName, Boolean.toString(value));
    }

    /** Marks a user, a group, a member or a role that is below the node of a user. */
    private void addPlace(MappedChange mapped) {
        boolean known = true;
        for (String path = JcrEventMapper.parentOf(mapped.getNodePath()); path.length() > 1; path = JcrEventMapper.parentOf(path)) {
            UserCheck check = check(path);
            if (check == UserCheck.USER) {
                mapped.getEvent().detail(DETAIL_INSIDE_USER_NODE, TRUE);
                return;
            }
            // Elsewhere, an answer that is missing changes nothing: no user of Jahia is there.
            known &= check.isKnown(mapped) || !NodePlace.isBelowUsers(path);
        }
        if (!known) {
            mapped.getEvent().detail(DETAIL_PLACE_VERIFIED, Boolean.FALSE.toString());
        }
    }

    /**
     * Gives the owner of an API token: the nearest parent node that is a user. Each user can make
     * folders below their own node and choose their names, so the path alone names no owner.
     */
    private void addOwner(MappedChange mapped) {
        String owner = null;
        boolean known = true;
        for (String path = JcrEventMapper.parentOf(mapped.getNodePath()); path.length() > 1; path = JcrEventMapper.parentOf(path)) {
            UserCheck check = check(path);
            if (check == UserCheck.USER && owner != null) {
                mapped.getEvent().detail(DETAIL_INSIDE_USER_NODE, TRUE);
                break;
            }
            if (check == UserCheck.USER) {
                owner = path;
            }
            known &= check.isKnown(mapped) || !NodePlace.isBelowUsers(path);
        }
        if (!known) {
            // The line keeps the name that the path gives.
            mapped.getEvent().detail(DETAIL_PLACE_VERIFIED, Boolean.FALSE.toString());
        }
        if (owner != null || known) {
            mapped.getEvent().target(owner == null ? null : JcrEventMapper.nameOf(owner));
        }
        String usualOwner = JcrEventMapper.parentOf(JcrEventMapper.parentOf(mapped.getNodePath()));
        boolean isUsual = owner == null ? !known : owner.equals(usualOwner) && NodePlace.isUsual(JcrEventMapper.Kind.USER, owner);
        if (!isUsual) {
            mapped.getEvent().detail(JcrEventMapper.DETAIL_UNUSUAL_PLACE, TRUE);
        }
    }

    /** One save can change many nodes below the same folders: each folder is read once. */
    private UserCheck check(String path) {
        return userNodes.computeIfAbsent(path, this::readUserCheck);
    }

    private UserCheck readUserCheck(String path) {
        try {
            if (session != null) {
                return userCheck(session.getNode(path).isNodeType(JcrEventMapper.TYPE_USER));
            }
        } catch (RepositoryException | RuntimeException e) {
            LOGGER.debug("The session cannot read {}: a system session answers", path, e);
        }
        try {
            return userCheck(userNodeTest.isUserNode(path));
        } catch (PathNotFoundException e) {
            LOGGER.debug("No node has the path {}", path, e);
            return UserCheck.GONE;
        } catch (RepositoryException | RuntimeException | LinkageError e) {
            LOGGER.debug("Cannot check that {} is the node of a user", path, e);
            return UserCheck.UNKNOWN;
        }
    }

    private static UserCheck userCheck(boolean isUserNode) {
        return isUserNode ? UserCheck.USER : UserCheck.NOT_A_USER;
    }
}
