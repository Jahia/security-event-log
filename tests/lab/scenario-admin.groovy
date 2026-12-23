// scenario-admin.groovy: the changes of an administrator that the security event log must record.
// The provisioning API runs it on the thread of the HTTP request, as the user of the request.
// It reads the password of the test user from the file that prepare.sh writes in the mounted folder.
import org.jahia.services.content.JCRSessionFactory
import org.jahia.services.content.JCRTemplate
import org.jahia.services.usermanager.JahiaGroupManagerService
import org.jahia.services.usermanager.JahiaUserManagerService
import org.jahia.osgi.BundleUtils
import org.osgi.service.cm.ConfigurationAdmin

def DIR = "/opt/cortex-provisioning"
def USER = "siemtest"
def GROUP = "siemgroup"
def ADMIN = "siemadmin"
def password = new File(DIR, "password.txt").text.trim()

def users = JahiaUserManagerService.getInstance()
def groups = JahiaGroupManagerService.getInstance()
def session = JCRSessionFactory.getInstance().getCurrentUserSession("default")

// 1. Two users, created with the session of the current user. The second one gets the role that
// opens the tools, so that scenario-http.sh can call them as a named user.
[USER, ADMIN].each { name ->
    if (users.lookupUser(name, session) == null) {
        users.createUser(name, password, new Properties(), session)
        session.save()
    }
}
def user = users.lookupUser(USER, session)
// A user session does not see /tools: the grant needs a system session.
JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
    systemSession.getNode("/tools").grantRoles("u:" + ADMIN, ["system-administrator"] as Set)
    systemSession.save()
    return null
}

// 2. A group and a member, created with a system session: the session hides the user.
JCRTemplate.getInstance().doExecuteWithSystemSession { systemSession ->
    def group = groups.lookupGroup(null, GROUP, systemSession)
    if (group == null) {
        group = groups.createGroup(null, GROUP, new Properties(), false, systemSession)
        systemSession.save()
    }
    group.addMember(users.lookupUser(USER, systemSession))
    systemSession.save()
    return null
}

// 3. A role granted on a site.
def site = session.getNode("/sites/systemsite")
site.grantRoles("u:" + USER, ["editor"] as Set)
session.save()

// 4. A profile property, a lock and an unlock, and a password change: one save each.
user.setProperty("j:firstName", "Siem")
session.save()
user.setProperty("j:accountLocked", true)
session.save()
user.setProperty("j:accountLocked", false)
session.save()
user.setPassword(password)
users.lookupUser(ADMIN, session).setPassword(password)
session.save()

// 5. An OSGi configuration that is created, then deleted.
def configAdmin = BundleUtils.getOsgiService(ConfigurationAdmin.class, null)
def configuration = configAdmin.getConfiguration("org.jahia.community.securityeventlog.labtest", null)
def properties = new Hashtable<String, Object>()
properties.put("password", "must-never-be-logged")
configuration.update(properties)
// Jahia stores a changed configuration in a file from another thread: let it end before the deletion.
Thread.sleep(1500)
configuration.delete()

// 6. An event of another module, on the topic of the extension contract. The helper of the Jahia
// core posts it: a Groovy script does not see the same Event class as the OSGi bundles.
org.jahia.osgi.FrameworkService.sendEvent("org/jahia/community/security/audit/LAB_EXTERNAL_EVENT", [
        actor     : "lab-producer-user",
        target    : USER,
        outcome   : "denied",
        reason    : "lab",
        sessionRef: "0123abcd",
        factor    : "totp",
        password  : "must-never-be-logged",
        request   : new Object()
], true)

// 7. A module that stops, then starts.
def candidates = ["bookmarks", "tags", "channels", "location", "skins"]
def bundle = org.jahia.osgi.FrameworkService.getBundleContext().bundles.find {
    it.symbolicName in candidates && it.state == org.osgi.framework.Bundle.ACTIVE
}
if (bundle == null) {
    throw new IllegalStateException("scenario-admin: no module of ${candidates} is active")
}
bundle.stop()
bundle.start()

// 8. A personal API token that is created, then deleted. The script never prints its value.
def tokenService = BundleUtils.getOsgiService("org.jahia.modules.apitokens.TokenService", null)
if (tokenService == null) {
    throw new IllegalStateException("scenario-admin: the personal-api-tokens module is not active")
}
tokenService.tokenBuilder(user.getPath(), "siem-lab-token", session).setActive(true).create()
session.save()
def details = tokenService.getTokenDetails(user.getPath(), "siem-lab-token", session)
tokenService.deleteToken(details.getKey(), session)
session.save()
