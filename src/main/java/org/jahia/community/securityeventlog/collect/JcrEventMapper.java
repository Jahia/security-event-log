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
    private static final String PROP_ACCOUNT_LOCKED = "j:accountLocked";
    private static final String PROP_INHERIT = "j:inherit";
    private static final String MEMBERS_SEGMENT = "/j:members/";
    private static final String ACL_SEGMENT = "/j:acl";
    private static final String TOKENS_SEGMENT = "/tokens/";
    private static final String SITES_PREFIX = "/sites/";
    private static final Pattern ACE_NAME = Pattern.compile("(GRANT|DENY)_([ug])_(.+)");

    /** Properties that Jahia writes by itself, or that say nothing about security. */
    private static final Set<String> IGNORED_PROPERTIES = Set.of(
            "jcr:primaryType", "jcr:uuid", "jcr:created", "jcr:createdBy", "jcr:lastModified", "jcr:lastModifiedBy",
            "j:lastPublished", "j:lastPublishedBy", "j:published", "j:nodename", "j:fullpath", "j:originWS",
            "jcr:lastLoginDate", "j:rememberMeTokens", "j:cookieToken", "j:invalidateSessionTime");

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
        byNode.forEach((path, nodeChanges) -> addEvents(mapped, path, nodeChanges));
        return mapped;
    }

    private static void addChange(Map<String, NodeChanges> byNode, ObservedChange change) {
        boolean property = change.getAction() == ObservedChange.Action.PROPERTY_CHANGED;
        String nodePath = property ? parentOf(change.getPath()) : change.getPath();
        if (change.getNodeTypes().contains(TYPE_EXTERNAL_PERMISSIONS)) {
            addExternalPermissionsChange(byNode, nodePath, property ? nameOf(change.getPath()) : null);
            return;
        }
        Kind kind = kindOf(change.getNodeTypes());
        if (kind != null) {
            byNode.computeIfAbsent(nodePath, path -> new NodeChanges(kind)).add(change, property ? nameOf(change.getPath()) : null);
        }
    }

    /**
     * External permissions are a part of the definition of the role above them: their change is a
     * change of that role. A property that Jahia writes by itself is no change of the role.
     *
     * @param nodePath the path of the external permissions node
     * @param property the name of the property that changed, or null when the node was added or removed
     */
    private static void addExternalPermissionsChange(Map<String, NodeChanges> byNode, String nodePath, String property) {
        if (property == null || !IGNORED_PROPERTIES.contains(property)) {
            byNode.computeIfAbsent(parentOf(nodePath), path -> new NodeChanges(Kind.ROLE)).externalPermissions.add(nameOf(nodePath));
        }
    }

    /** @return the kind of a node with these types, or null for a node that the module does not record */
    static Kind kindOf(List<String> nodeTypes) {
        if (nodeTypes.contains(TYPE_EXTERNAL_ACE)) {
            // Jahia derives these entries from the real ones: they would report each change twice.
            return null;
        }
        if (nodeTypes.contains(TYPE_ACE)) {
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
        if (changes.added || changes.removed) {
            addSimple(mapped, path, changes, "USER", EventNames.CATEGORY_USER, user);
            return;
        }
        Set<String> properties = new TreeSet<>(changes.properties);
        if (properties.remove(PROP_PASSWORD)) {
            mapped.add(mappedChange("USER_PASSWORD_CHANGED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user));
        }
        if (properties.remove(PROP_ACCOUNT_LOCKED)) {
            mapped.add(mappedChange("USER_LOCK_CHANGED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user));
        }
        if (!properties.isEmpty()) {
            mapped.add(mappedChange("USER_UPDATED", EventNames.CATEGORY_USER, Kind.USER, path, true).target(user)
                    .properties(properties));
        }
    }

    /** The three events of a node with nothing special: created, deleted, updated. */
    private static void addSimple(List<MappedChange> mapped, String path, NodeChanges changes, String prefix,
            String category, String target) {
        if (changes.replaced()) {
            // The node was removed and added again in one save: it exists, with other content.
            mapped.add(mappedChange(prefix + "_UPDATED", category, changes.kind, path, true).target(target)
                    .properties(changes.properties));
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
     * of the role, and the event names them.
     */
    private static void addRoleEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        int before = mapped.size();
        addSimple(mapped, path, changes, "ROLE", EventNames.CATEGORY_ACCESS, nameOf(path));
        if (changes.externalPermissions.isEmpty() || changes.added != changes.removed) {
            return;
        }
        if (mapped.size() == before) {
            mapped.add(mappedChange("ROLE_UPDATED", EventNames.CATEGORY_ACCESS, Kind.ROLE, path, true).target(nameOf(path)));
        }
        mapped.get(before).getEvent().detail(DETAIL_EXTERNAL_PERMISSIONS, String.join(",", changes.externalPermissions));
    }

    private static void addMemberEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        int members = path.indexOf(MEMBERS_SEGMENT);
        if (members < 0 || changes.added == changes.removed) {
            // No change of the node, or a member that left and joined again in one save.
            return;
        }
        String groupPath = path.substring(0, members);
        String memberPath = path.substring(members + MEMBERS_SEGMENT.length() - 1);
        String eventType = changes.removed ? "GROUP_MEMBER_REMOVED" : "GROUP_MEMBER_ADDED";
        MappedChange draft = mappedChange(eventType, EventNames.CATEGORY_GROUP, Kind.MEMBER, path, !changes.removed)
                .target(nameOf(groupPath));
        draft.getEvent().path(groupPath).detail("member", memberPath).detail("memberName", nameOf(memberPath));
        mapped.add(draft);
    }

    private static void addAceEvent(List<MappedChange> mapped, String path, NodeChanges changes) {
        String eventType = aceEventType(changes);
        if (eventType == null) {
            return;
        }
        boolean exists = !changes.removed || changes.replaced();
        MappedChange draft = mappedChange(eventType, EventNames.CATEGORY_ACCESS, Kind.ACE, path, exists);
        String entry = nameOf(path);
        draft.getEvent().path(contentPathOf(path)).detail("entry", entry);
        Matcher matcher = ACE_NAME.matcher(entry);
        if (matcher.matches()) {
            draft.getEvent().target(matcher.group(3))
                    .detail("aceType", matcher.group(1))
                    .detail("principalType", "u".equals(matcher.group(2)) ? "user" : "group");
        }
        mapped.add(draft);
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
            draft.getEvent().path(contentPathOf(path));
            mapped.add(draft);
        } else if (changes.properties.contains(PROP_INHERIT)) {
            // Jahia writes the property only to change the inheritance, also on a list that it just created.
            MappedChange draft = mappedChange("ACL_INHERITANCE_CHANGED", EventNames.CATEGORY_ACCESS, Kind.ACL, path, true);
            draft.getEvent().path(contentPathOf(path));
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
        return new MappedChange(event, kind, path, nodeExists);
    }

    /** @return the path of the node that an ACL or one of its entries protects */
    private static String contentPathOf(String path) {
        int acl = path.lastIndexOf(ACL_SEGMENT);
        if (acl < 0) {
            return path;
        }
        return acl == 0 ? "/" : path.substring(0, acl);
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

    private static String parentOf(String path) {
        int slash = path.lastIndexOf('/');
        return slash <= 0 ? "/" : path.substring(0, slash);
    }

    private static String nameOf(String path) {
        return path.substring(path.lastIndexOf('/') + 1);
    }

    /** The changes of one node in one save. */
    private static final class NodeChanges {

        private final Kind kind;
        private boolean added;
        private boolean removed;
        private final Set<String> properties = new TreeSet<>();
        /** For a role: the names of its external permissions nodes that the save added, changed or removed. */
        private final Set<String> externalPermissions = new TreeSet<>();

        NodeChanges(Kind kind) {
            this.kind = kind;
        }

        /** @return true when one save removed the node and added it again */
        boolean replaced() {
            return added && removed;
        }

        void add(ObservedChange change, String property) {
            if (change.getAction() == ObservedChange.Action.NODE_ADDED) {
                added = true;
            } else if (change.getAction() == ObservedChange.Action.NODE_REMOVED) {
                removed = true;
            } else if (!IGNORED_PROPERTIES.contains(property)) {
                properties.add(property);
            }
        }
    }
}
