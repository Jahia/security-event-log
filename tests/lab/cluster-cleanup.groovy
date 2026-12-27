// cluster-cleanup.groovy: removes what cluster-user.groovy created.
import org.jahia.services.content.JCRSessionFactory
import org.jahia.services.content.JCRTemplate
import org.jahia.services.usermanager.JahiaUserManagerService

def USER = "siemcluster"
JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
    systemSession.getNode("/").revokeRolesForPrincipal("u:" + USER)
    systemSession.save()
    return null
}
def users = JahiaUserManagerService.getInstance()
def session = JCRSessionFactory.getInstance().getCurrentUserSession("default")
def user = users.lookupUser(USER, session)
// Jahia removes a user node only with a system session.
if (user != null) {
    def userPath = user.getPath()
    JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
        users.deleteUser(userPath, systemSession)
        systemSession.save()
        return null
    }
}
