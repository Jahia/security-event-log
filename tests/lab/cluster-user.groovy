// cluster-user.groovy: the test user of the cluster scenario. The user gets the role of the module
// and no other right, so the scenario proves the permission on each node.
// The script reads the secret of the user from the file that prepare.sh writes in the mounted folder.
import org.jahia.services.content.JCRSessionFactory
import org.jahia.services.content.JCRTemplate
import org.jahia.services.usermanager.JahiaUserManagerService

def USER = "siemcluster"
def ROLE = "security-event-log-administrator"
def secret = new File("/opt/cortex-provisioning", "password.txt").text.trim()

def users = JahiaUserManagerService.getInstance()
def session = JCRSessionFactory.getInstance().getCurrentUserSession("default")
if (users.lookupUser(USER, session) == null) {
    users.createUser(USER, secret, new Properties(), session)
    session.save()
}
// The role of the module is a server role: the grant is on the root node, with a system session.
JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
    systemSession.getNode("/").grantRoles("u:" + USER, [ROLE] as Set)
    systemSession.save()
    return null
}
log.info("security-event-log: the user of the cluster scenario has the role " + ROLE)
