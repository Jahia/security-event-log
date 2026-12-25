// Posts an event to the topic of the module, as another module does.
// The event breaks three rules of the topic on purpose: the session reference is not a hash,
// one field has the name of a secret, and one field is an object.
org.jahia.osgi.FrameworkService.sendEvent("org/jahia/community/security/audit/EVENT_TYPE", [
        actor     : "ACTOR_NAME",
        target    : "TARGET_NAME",
        outcome   : "OUTCOME_VALUE",
        reason    : "cypress",
        path      : "/cms/reset?code=QUERY_VALUE",
        sessionRef: "RAW_SESSION_ID",
        factor    : "totp",
        password  : "SECRET_VALUE",
        request   : new Object()
], true)
setResult("posted")
