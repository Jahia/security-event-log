// scenario-cleanup.groovy: removes what scenario-admin.groovy created. Each removal is an event too.
import org.jahia.services.content.JCRSessionFactory
import org.jahia.services.content.JCRTemplate
import org.jahia.services.usermanager.JahiaGroupManagerService
import org.jahia.services.usermanager.JahiaUserManagerService

def USER = "siemtest"
def GROUP = "siemgroup"
def ADMIN = "siemadmin"
def users = JahiaUserManagerService.getInstance()
def groups = JahiaGroupManagerService.getInstance()
def session = JCRSessionFactory.getInstance().getCurrentUserSession("default")

def site = session.getNode("/sites/systemsite")
site.revokeRolesForPrincipal("u:" + USER)
session.save()

def group = groups.lookupGroup(null, GROUP, session)
def user = users.lookupUser(USER, session)
if (group != null && user != null) {
    group.removeMember(user)
    session.save()
}
if (group != null) {
    groups.deleteGroup(group.getPath(), session)
    session.save()
}
JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
    systemSession.getNode("/tools").revokeRolesForPrincipal("u:" + ADMIN)
    systemSession.save()
    return null
}
// Jahia removes a user node only with a system session.
[USER, ADMIN].each { name ->
    def found = users.lookupUser(name, session)
    if (found != null) {
        def userPath = found.getPath()
        JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
            users.deleteUser(userPath, systemSession)
            systemSession.save()
            return null
        }
    }
}
