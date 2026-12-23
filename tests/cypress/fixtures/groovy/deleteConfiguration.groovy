import org.jahia.osgi.BundleUtils
import org.osgi.service.cm.ConfigurationAdmin

// Deletes the OSGi configuration CONFIG_PID. The provisioning API has no operation for that.
def admin = BundleUtils.getOsgiService(ConfigurationAdmin.class, null)
def configurations = admin.listConfigurations("(service.pid=CONFIG_PID)")
configurations.each { it.delete() }
setResult(configurations == null ? 0 : configurations.length)
