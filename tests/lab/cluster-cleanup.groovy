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
if (user != null) {
    users.deleteUser(user.getPath(), session)
    session.save()
}
