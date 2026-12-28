package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns the changes of one save of the content repository into security events. The changes of one
 * node give one event: a new user is one USER_CREATED, not one event for each property.
 * <p>
 * An event names the properties that changed, and never a value.
 */
final class JcrEventMapper {

    /** The kinds of node that the module records. */
    enum Kind {
        USER, GROUP, MEMBER, ACE, ACL, ROLE, TOKEN
    }

    static final String TYPE_USER = "jnt:user";
    static final String TYPE_GROUP = "jnt:group";
    static final String TYPE_MEMBER = "jnt:member";
    static final String TYPE_ACE = "jnt:ace";
    static final String TYPE_EXTERNAL_ACE = "jnt:externalAce";
    static final String TYPE_ACL = "jnt:acl";
    static final String TYPE_ROLE = "jnt:role";
    /** A child node of a role, which holds the permissions that the role gives on another part of the tree. */
    static final String TYPE_EXTERNAL_PERMISSIONS = "jnt:externalPermissions";
    static final String TYPE_TOKEN = "patnt:token";

    private static final String PROP_PASSWORD = "j:password";
    private static final String DETAIL_EXTERNAL_PERMISSIONS = "externalPermissions";
    /** One save removed the node and added it again. */
    static final String DETAIL_REPLACED = "replaced";
    /** Jahia made the entry from a real one, to apply the external permissions of a role. */
    static final String DETAIL_DERIVED = "derived";
    /** The node is not at a place where Jahia reads the nodes of its kind. */
    static final String DETAIL_UNUSUAL_PLACE = "unusualPlace";
    /** The prefix of the properties that the repository keeps for itself. */
    private static final String REPOSITORY_PREFIX = "jcr:";
    private static final String PROP_ACCOUNT_LOCKED = "j:accountLocked";
    private static final String PROP_INHERIT = "j:inherit";
    /** The reference of a member node to its user or group: Jahia reads the member from it. */
    static final String PROP_MEMBER = "j:member";
    static final String DETAIL_MEMBER = "member";
    static final String DETAIL_MEMBER_NAME = "memberName";
    /** The member that the path of the member node names, when its reference names another one. */
    static final String DETAIL_MEMBER_NODE = "memberNode";
    static final String DETAIL_ACE_TYPE = "aceType";
    static final String DETAIL_PRINCIPAL_TYPE = "principalType";
    static final String PRINCIPAL_USER = "user";
    static final String PRINCIPAL_GROUP = "group";
    private static final String MEMBERS_SEGMENT = "/j:members/";
    private static final String TOKENS_SEGMENT = "/tokens/";
    private static final String SITES_PREFIX = "/sites/";
    private static final Pattern ACE_NAME = Pattern.compile("(GRANT|DENY)_([ug])_(.+)");

    /** Properties that Jahia writes by itself, or that say nothing about security. */
    private static final Set<String> IGNORED_PROPERTIES = Set.of(
            "jcr:primaryType", "jcr:uuid", "jcr:created", "jcr:createdBy", "jcr:lastModified", "jcr:lastModifiedBy",
            "j:lastPublished", "j:lastPublishedBy", "j:published", "j:nodename", "j:fullpath", "j:originWS",
            "jcr:lastLoginDate");
    /**
     * Properties of a user node that keep a sign-in alive or end it. Jahia writes them with a system
     * session at a login, and that says nothing. A person who writes them changes how the account is used.
     */
    private static final Set<String> SIGN_IN_PROPERTIES = Set.of("j:rememberMeTokens", "j:cookieToken", "j:invalidateSessionTime");

    private JcrEventMapper() {
        // static helpers only
    }

    /**
     * @param changes the changes of one save, in their order
     * @return the events to record, in the order of the first change of each node
     */
    static List<MappedChange> map(List<ObservedChange> changes) {
        Map<String, NodeChanges> byNode = new LinkedHashMap<>();
        for (ObservedChange change : changes) {
            addChange(byNode, change);
        }
        List<MappedChange> mapped = new ArrayList<>();
        for (NodeChanges nodeChanges : byNode.values()) {
            nodeChanges.settleNewOrder();
            addEvents(mapped, nodeChanges.path, nodeChanges);
        }
        return mapped;
    }

    /**
     * One save can remove a node and put a node of another kind at the same path. The two nodes are
     * not the same thing, so the changes are kept by path and by kind.
     */
    private static NodeChanges changesOf(Map<String, NodeChanges> byNode, Kind kind, String path) {
        return byNode.computeIfAbsent(kind.name() + ' ' + path, key -> new NodeChanges(kind, path));
    }

    private static void addChange(Map<String, NodeChanges> byNode, ObservedChange change) {
        boolean property = change.getAction() == ObservedChange.Action.PROPERTY_CHANGED;
        String nodePath = property ? parentOf(change.getPath()) : change.getPath();
        if (change.getNodeTypes().contains(TYPE_EXTERNAL_PERMISSIONS)) {
            if (change.getAction() == ObservedChange.Action.NODE_REORDERED) {
                changesOf(byNode, Kind.ROLE, parentOf(nodePath)).reorderedExternalPermissions.add(nameOf(nodePath));
            } else {
                addExternalPermissionsChange(byNode, nodePath, property ? nameOf(change.getPath()) : null);
            }
            return;
        }
        Kind kind = kindOf(change.getNodeTypes());
        if (kind != null) {
            NodeChanges nodeChanges = changesOf(byNode, kind, nodePath);
            nodeChanges.add(change, property ? nameOf(change.getPath()) : null);
            nodeChanges.derived |= change.getNodeTypes().contains(TYPE_EXTERNAL_ACE);
        }
    }

    /**
     * External permissions are a part of the definition of the role above them: their change is a
     * change of that role. A property that Jahia or the repository writes by itself is no change of
     * the role.
     *
     * @param nodePath the path of the external permissions node
     * @param property the name of the property that changed, or null when the node was added or removed
     */
    private static void addExternalPermissionsChange(Map<String, NodeChanges> byNode, String nodePath, String property) {
        NodeChanges role = changesOf(byNode, Kind.ROLE, parentOf(nodePath));
        if (property == null) {
            role.addedOrRemovedExternalPermissions.add(nameOf(nodePath));
        } else if (!(property.startsWith(REPOSITORY_PREFIX) || IGNORED_PROPERTIES.contains(property))) {
            role.externalPermissions.add(nameOf(nodePath));
        }
    }

    /** @return the kind of a node with these types, or null for a node that the module does not record */
    static Kind kindOf(List<String> nodeTypes) {
        if (nodeTypes.contains(TYPE_ACE) || nodeTypes.contains(TYPE_EXTERNAL_ACE)) {
            // An entry that Jahia derives from a real one is recorded too: a save can change it alone.
            return Kind.ACE;
        }
        if (nodeTypes.contains(TYPE_ACL)) {
            return Kind.ACL;
        }
        if (nodeTypes.contains(TYPE_USER)) {
            return Kind.USER;
        }
        if (nodeTypes.contains(TYPE_GROUP)) {
            return Kind.GROUP;
        }
        if (nodeTypes.contains(TYPE_MEMBER)) {
            return Kind.MEMBER;
        }
        if (nodeTypes.contains(TYPE_ROLE)) {
            return Kind.ROLE;
        }
        return nodeTypes.contains(TYPE_TOKEN) ? Kind.TOKEN : null;
    }

    private static void addEvents(List<MappedChange> mapped, String path, NodeChanges changes) {
        switch (changes.kind) {
            case USER:
                addUserEvents(mapped, path, changes);
                break;
            case GROUP:
                addSimple(mapped, path, changes, "GROUP", EventNames.CATEGORY_GROUP, nameOf(path));
                break;
            case MEMBER:
                addMemberEvent(mapped, path, changes);
                break;
            case ACE:
                addAceEvent(mapped, path, changes);
                break;
            case ACL:
                addAclEvent(mapped, path, changes);
                break;
            case ROLE:
                addRoleEvent(mapped, path, changes);
                break;
            default:
                addTokenEvent(mapped, path, changes);
                break;
        }
    }

    private static void addUserEvents(List<MappedChange> mapped, String path, NodeChanges changes) {
        String user = nameOf(path);
        if (changes.added != changes.removed) {
            addSimple(mapped, path, changes, "USER", EventNames.CATEGORY_USER, user);
            return;
        }
        // A node that one save removed and added again can hold another password and another lock state.
        boolean replaced = changes.replaced();
        int before = mapped.size();
        Set<String> properties = new TreeSet<>(changes.properties);
        if (properties.remove(PROP_PASSWORD) || replaced) {
            mapped.add(mappedChange("USER_PASSWORD_CHANGED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user));
        }
        if (properties.remove(PROP_ACCOUNT_LOCKED) || replaced) {
            mapped.add(mappedChange("USER_LOCK_CHANGED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user));
        }
        if (!properties.isEmpty() || replaced) {
            mapped.add(mappedChange("USER_UPDATED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user)
                    .properties(properties));
        }
        if (replaced) {
            mapped.subList(before, mapped.size()).forEach(MappedChange::replaced);
        }
    }

    /** The three events of a node with nothing special: created, deleted, updated. */
    private static void addSimple(List<MappedChange> mapped, String path, NodeChanges changes, String prefix,
            String category, String target) {
        if (changes.replaced()) {
            // The node was removed and added again in one save: it exists, with other content.
            mapped.add(mappedChange(prefix + "_UPDATED", category, changes.kind, path, true).target(target)
                    .properties(changes.properties).replaced());
        } else if (changes.removed) {
            mapped.add(mappedChange(prefix + "_DELETED", category, changes.kind, path, false).target(target));
        } else if (changes.added) {
            mapped.add(mappedChange(prefix + "_CREATED", category, changes.kind, path, true).target(target));
        } else if (!changes.properties.isEmpty()) {
            mapped.add(mappedChange(prefix + "_UPDATED", category, changes.kind, path, true).target(target)
                    .properties(changes.properties));
        }
    }

    /**
     * A role that the save created or deleted gives one event, also when its external permissions
     * changed in the same save. In the other cases, a change of the external permissions is an update
     * of the role, and the event names them. When only the external permissions changed, nothing in
     * the save says that the node above them is a role: the listener checks it.
     */
    private static void addRoleEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        int before = mapped.size();
        addSimple(mapped, path, changes, "ROLE", EventNames.CATEGORY_ACCESS, nameOf(path));
        if (changes.externalPermissions.isEmpty() || changes.added != changes.removed) {
            return;
        }
        if (mapped.size() == before) {
            mapped.add(mappedChange("ROLE_UPDATED", EventNames.CATEGORY_ACCESS, Kind.ROLE, path, true).target(nameOf(path))
                    .verifyRole());
        }
        mapped.get(before).getEvent().detailList(DETAIL_EXTERNAL_PERMISSIONS, changes.externalPermissions);
    }

    private static void addMemberEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        // A members folder accepts other members folders. Jahia gives the membership to the group
        // before the first one of the path, so the module cuts the path there too.
        int members = path.indexOf(MEMBERS_SEGMENT);
        String eventType = memberEventType(changes);
        if (members < 0 || eventType == null) {
            // No change of the membership.
            return;
        }
        // A member node that one save removed and added again can name another principal: it is recorded again.
        boolean exists = changes.added || !changes.removed;
        String groupPath = path.substring(0, members);
        String memberPath = path.substring(members + MEMBERS_SEGMENT.length() - 1);
        MappedChange draft = mappedChange(eventType, EventNames.CATEGORY_GROUP, Kind.MEMBER, path, exists)
                .target(nameOf(groupPath)).nameClaim(memberPath);
        // The name of the node says who the member is. The listener reads the reference of a node that exists.
        draft.getEvent().path(groupPath).detail(DETAIL_MEMBER, memberPath).detail(DETAIL_MEMBER_NAME, nameOf(memberPath));
        if (changes.replaced()) {
            draft.replaced();
        }
        mapped.add(draft);
    }

    private static String memberEventType(NodeChanges changes) {
        if (changes.added) {
            return "GROUP_MEMBER_ADDED";
        }
        if (changes.removed) {
            return "GROUP_MEMBER_REMOVED";
        }
        // Jahia reads the member from the reference: a new reference is another member.
        return changes.properties.contains(PROP_MEMBER) ? "GROUP_MEMBER_CHANGED" : null;
    }

    private static void addAceEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        String eventType = aceEventType(changes);
        if (eventType == null) {
            return;
        }
        boolean exists = !changes.removed || changes.replaced();
        MappedChange draft = mappedChange(eventType, EventNames.CATEGORY_ACCESS, Kind.ACE, path, exists);
        String entry = nameOf(path);
        draft.getEvent().path(NodePlace.protectedNodeOf(Kind.ACE, path)).detail("entry", entry);
        Matcher matcher = ACE_NAME.matcher(entry);
        if (matcher.matches()) {
            // The name of the entry says who it is for. The listener reads the properties of an entry that exists.
            draft.nameClaim(aceClaim(matcher.group(1), matcher.group(2) + ':' + matcher.group(3)));
            draft.getEvent().target(matcher.group(3))
                    .detail(DETAIL_ACE_TYPE, matcher.group(1))
                    .detail(DETAIL_PRINCIPAL_TYPE, "u".equals(matcher.group(2)) ? PRINCIPAL_USER : PRINCIPAL_GROUP);
        }
        if (changes.derived) {
            draft.getEvent().detail(DETAIL_DERIVED, "true");
        }
        if (changes.replaced()) {
            draft.replaced();
        }
        mapped.add(draft);
    }

    /**
     * @param aceType   GRANT or DENY
     * @param principal the principal as Jahia writes it, for example {@code u:bob}
     * @return one text to compare what the name of an entry says with what its properties say
     */
    static String aceClaim(String aceType, String principal) {
        return aceType + ' ' + principal;
    }

    private static String aceEventType(NodeChanges changes) {
        if (changes.replaced()) {
            // The entry was removed and added again in one save: it exists, possibly with other roles.
            return "ACL_ENTRY_CHANGED";
        }
        if (changes.removed) {
            return "ACL_ENTRY_REMOVED";
        }
        if (changes.added) {
            return "ACL_ENTRY_ADDED";
        }
        return changes.properties.isEmpty() ? null : "ACL_ENTRY_CHANGED";
    }

    private static void addAclEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        if (changes.removed && !changes.added) {
            MappedChange draft = mappedChange("ACL_REMOVED", EventNames.CATEGORY_ACCESS, Kind.ACL, path, false);
            draft.getEvent().path(NodePlace.protectedNodeOf(Kind.ACL, path));
            mapped.add(draft);
        } else if (changes.properties.contains(PROP_INHERIT)) {
            // Jahia writes the property only to change the inheritance, also on a list that it just created.
            MappedChange draft = mappedChange("ACL_INHERITANCE_CHANGED", EventNames.CATEGORY_ACCESS, Kind.ACL, path, true);
            draft.getEvent().path(NodePlace.protectedNodeOf(Kind.ACL, path));
            mapped.add(draft);
        }
    }

    private static void addTokenEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        int tokens = path.lastIndexOf(TOKENS_SEGMENT);
        String owner = tokens < 0 ? null : nameOf(path.substring(0, tokens));
        int before = mapped.size();
        addSimple(mapped, path, changes, "API_TOKEN", EventNames.CATEGORY_TOKEN, owner);
        if (mapped.size() > before) {
            mapped.get(before).getEvent().detail("tokenName", nameOf(path));
        }
    }

    private static MappedChange mappedChange(String eventType, String category, Kind kind, String path, boolean nodeExists) {
        SecurityEvent.Builder event = SecurityEvent.builder(eventType, category, EventNames.SOURCE_JCR)
                .path(path).site(siteOf(path));
        if (!NodePlace.isUsual(kind, path)) {
            event.detail(DETAIL_UNUSUAL_PLACE, "true");
        }
        return new MappedChange(event, eventType, kind, path, nodeExists);
    }

    /** @return the key of the site of a path below /sites, else null */
    static String siteOf(String path) {
        if (!path.startsWith(SITES_PREFIX)) {
            return null;
        }
        int end = path.indexOf('/', SITES_PREFIX.length());
        String site = end < 0 ? path.substring(SITES_PREFIX.length()) : path.substring(SITES_PREFIX.length(), end);
        return site.isEmpty() ? null : site;
    }

    /** @return true for a change of a property that Jahia writes with a system session when a user signs in */
    static boolean isSignInProperty(ObservedChange change) {
        return change.getAction() == ObservedChange.Action.PROPERTY_CHANGED && SIGN_IN_PROPERTIES.contains(nameOf(change.getPath()));
    }

    static String parentOf(String path) {
        int slash = path.lastIndexOf('/');
        return slash <= 0 ? "/" : path.substring(0, slash);
    }

    static String nameOf(String path) {
        return path.substring(path.lastIndexOf('/') + 1);
    }

    /** The changes of one node in one save. */
    private static final class NodeChanges {

        private final Kind kind;
        private final String path;
        /** For an access control entry: Jahia made it from a real one. */
        private boolean derived;
        private boolean added;
        private boolean removed;
        private final Set<String> properties = new TreeSet<>();
        /** For a role: the names of its external permissions nodes that the save added, changed or removed. */
        private final Set<String> externalPermissions = new TreeSet<>();
        private final Set<String> addedOrRemovedExternalPermissions = new TreeSet<>();
        private final Set<String> reorderedExternalPermissions = new TreeSet<>();
        private boolean reordered;

        NodeChanges(Kind kind, String path) {
            this.kind = kind;
            this.path = path;
        }

        /** @return true when one save removed the node and added it again */
        boolean replaced() {
            return added && removed;
        }

        /**
         * A new order of the nodes is no change of security. The repository reports it as a removal
         * and an addition of the same node, so this method removes the two from the changes.
         */
        void settleNewOrder() {
            if (reordered && added && removed) {
                added = false;
                removed = false;
            }
            addedOrRemovedExternalPermissions.removeAll(reorderedExternalPermissions);
            externalPermissions.addAll(addedOrRemovedExternalPermissions);
        }

        void add(ObservedChange change, String property) {
            if (change.getAction() == ObservedChange.Action.NODE_ADDED) {
                added = true;
            } else if (change.getAction() == ObservedChange.Action.NODE_REMOVED) {
                removed = true;
            } else if (change.getAction() == ObservedChange.Action.NODE_REORDERED) {
                reordered = true;
            } else if (!IGNORED_PROPERTIES.contains(property)) {
                properties.add(property);
            }
        }
    }
}
