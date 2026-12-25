import org.jahia.services.content.JCRCallback
import org.jahia.services.content.JCRTemplate

// Removes one node, when it exists.
JCRTemplate.getInstance().doExecuteWithSystemSession(null, "default", null, { session ->
    if (session.nodeExists("NODE_PATH")) {
        session.getNode("NODE_PATH").remove()
        session.save()
    }
    return null
} as JCRCallback)
setResult("removed")
