package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.osgi.service.cm.ConfigurationEvent;
import org.osgi.service.cm.SynchronousConfigurationListener;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;

/**
 * Records the OSGi configurations that change or are deleted. The log names the configuration, and
 * never a value: a configuration can hold a password.
 */
@Component(service = SynchronousConfigurationListener.class, immediate = true)
public class ConfigurationCollector implements SynchronousConfigurationListener {

    static final String EVENT_UPDATED = "OSGI_CONFIG_UPDATED";
    static final String EVENT_DELETED = "OSGI_CONFIG_DELETED";

    private SecurityEventLog eventLog;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Override
    public void configurationEvent(ConfigurationEvent event) {
        String eventType = eventTypeOf(event.getType());
        if (eventType == null) {
            return;
        }
        eventLog.recordEvent(SecurityEvent.builder(eventType, EventNames.CATEGORY_CONFIGURATION, EventNames.SOURCE_OSGI)
                .target(event.getPid())
                .detail("factoryPid", event.getFactoryPid())
                .build());
    }

    static String eventTypeOf(int configurationEventType) {
        switch (configurationEventType) {
            case ConfigurationEvent.CM_UPDATED:
                return EVENT_UPDATED;
            case ConfigurationEvent.CM_DELETED:
                return EVENT_DELETED;
            default:
                return null;
        }
    }
}
