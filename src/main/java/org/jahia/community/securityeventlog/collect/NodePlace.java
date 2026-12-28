package org.jahia.community.securityeventlog.collect;

import java.util.regex.Pattern;

/**
 * The places of the repository where Jahia reads the users, the groups, the roles and the access
 * control lists. A node of one of these types can be at another place, for example in the contents of
 * a site, and Jahia then does not use it as what its type says.
 */
final class NodePlace {

    private static final Pattern BELOW_USERS = Pattern.compile("(?:/sites/[^/]+)?/users/.+", Pattern.DOTALL);
    private static final Pattern BELOW_GROUPS = Pattern.compile("(?:/sites/[^/]+)?/groups/.+", Pattern.DOTALL);
    private static final String ROLES_PREFIX = "/roles/";
    private static final String ACL_NAME = "j:acl";

    private NodePlace() {
        // static helpers only
    }

    /**
     * @param kind the kind of a node
     * @param path the path of the node
     * @return true when Jahia reads the nodes of this kind there. The path does not tell the owner of
     *         an API token, so an API token always gives true: {@link NodeReader} looks for the owner.
     */
    static boolean isUsual(JcrEventMapper.Kind kind, String path) {
        switch (kind) {
            case USER:
                return isBelowUsers(path);
            case GROUP:
            case MEMBER:
                return BELOW_GROUPS.matcher(path).matches();
            case ROLE:
                return path.startsWith(ROLES_PREFIX);
            case ACE:
                return ACL_NAME.equals(JcrEventMapper.nameOf(JcrEventMapper.parentOf(path)));
            case ACL:
                return ACL_NAME.equals(JcrEventMapper.nameOf(path));
            default:
                return true;
        }
    }

    /** @return true for a path below a folder of users, of the server or of a site */
    static boolean isBelowUsers(String path) {
        return BELOW_USERS.matcher(path).matches();
    }

    /**
     * @param kind {@code ACL} for a list, {@code ACE} for an entry
     * @param path the path of the list or of the entry
     * @return the path of the node that it protects, or the path itself when it protects none
     */
    static String protectedNodeOf(JcrEventMapper.Kind kind, String path) {
        if (!isUsual(kind, path)) {
            return path;
        }
        String list = kind == JcrEventMapper.Kind.ACE ? JcrEventMapper.parentOf(path) : path;
        return JcrEventMapper.parentOf(list);
    }
}
