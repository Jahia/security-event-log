import org.jahia.services.content.JCRCallback
import org.jahia.services.content.JCRTemplate
import org.jahia.services.usermanager.JahiaUserManagerService

// Writes three nodes whose name or place says another thing than what Jahia applies:
// a member node and an access control entry with the name of another principal,
// and a group below the node of a user.
JCRTemplate.getInstance().doExecuteWithSystemSession(null, "default", null, { session ->
    def user = JahiaUserManagerService.getInstance().lookupUser("USER_NAME", session)

    def member = session.getNode("/groups/GROUP_NAME/j:members").addNode("NODE_NAME", "jnt:member")
    member.setProperty("j:member", user.getIdentifier())

    def entry = session.getNode("/sites/SITE_KEY/j:acl").addNode("GRANT_u_NODE_NAME", "jnt:ace")
    entry.setProperty("j:aceType", "GRANT")
    entry.setProperty("j:principal", "u:USER_NAME")
    entry.setProperty("j:protected", false)
    entry.setProperty("j:roles", ["reader"] as String[])

    user.addNode("administrators", "jnt:group")

    session.save()
    return null
} as JCRCallback)
setResult("written")
