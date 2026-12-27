package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.osgi.service.cm.ConfigurationEvent;
import org.osgi.service.cm.SynchronousConfigurationListener;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Records the OSGi configurations that change or are deleted. The log names the configuration, and
 * never a value: a configuration can hold a password.
 */
@Component(service = SynchronousConfigurationListener.class, immediate = true)
public class ConfigurationCollector implements SynchronousConfigurationListener {

    private static final Logger LOGGER = LoggerFactory.getLogger(ConfigurationCollector.class);

    static final String EVENT_UPDATED = "OSGI_CONFIG_UPDATED";
    static final String EVENT_DELETED = "OSGI_CONFIG_DELETED";

    private SecurityEventLog eventLog;
    private LossCounter losses;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    @Override
    public void configurationEvent(ConfigurationEvent event) {
        String eventType = eventTypeOf(event.getType());
        if (eventType == null) {
            return;
        }
        try {
            eventLog.recordEvent(SecurityEvent.builder(eventType, EventNames.CATEGORY_CONFIGURATION, EventNames.SOURCE_OSGI)
                    .target(event.getPid())
                    .detail("factoryPid", event.getFactoryPid())
                    .build());
        } catch (RuntimeException | LinkageError e) {
            // The configuration service catches an exception of a listener: the event must be counted here.
            losses.lose("a change of a configuration", e);
        }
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
