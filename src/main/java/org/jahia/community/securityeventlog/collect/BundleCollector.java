package org.jahia.community.securityeventlog.collect;

import org.jahia.community.securityeventlog.EventNames;
import org.jahia.community.securityeventlog.LossCounter;
import org.jahia.community.securityeventlog.SecurityEvent;
import org.jahia.community.securityeventlog.SecurityEventLog;
import org.jahia.osgi.FrameworkService;
import org.osgi.framework.Bundle;
import org.osgi.framework.BundleContext;
import org.osgi.framework.BundleEvent;
import org.osgi.framework.SynchronousBundleListener;
import org.osgi.service.component.annotations.Activate;
import org.osgi.service.component.annotations.Component;
import org.osgi.service.component.annotations.Deactivate;
import org.osgi.service.component.annotations.Reference;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.util.function.BooleanSupplier;

/**
 * Records the modules and the other OSGi bundles that are installed, started, stopped, updated or
 * uninstalled. The listener is synchronous: it runs on the thread that changes the bundle, so it
 * sees the request of an administrator when there is one.
 * <p>
 * The start of the server starts every bundle. These events are not recorded: the log starts when
 * the OSGi framework is up.
 */
@Component(service = {}, immediate = true)
public class BundleCollector implements SynchronousBundleListener {

    private static final Logger LOGGER = LoggerFactory.getLogger(BundleCollector.class);

    private SecurityEventLog eventLog;
    private LossCounter losses;
    private BooleanSupplier frameworkStarted = BundleCollector::isFrameworkStarted;
    private BundleContext bundleContext;

    @Reference
    public void setEventLog(SecurityEventLog eventLog) {
        this.eventLog = eventLog;
        this.losses = new LossCounter(eventLog, LOGGER);
    }

    /** For the tests. */
    void setFrameworkStarted(BooleanSupplier frameworkStarted) {
        this.frameworkStarted = frameworkStarted;
    }

    @Activate
    public void activate(BundleContext context) {
        this.bundleContext = context;
        context.addBundleListener(this);
    }

    @Deactivate
    public void deactivate() {
        if (bundleContext != null) {
            bundleContext.removeBundleListener(this);
        }
    }

    @Override
    public void bundleChanged(BundleEvent event) {
        String eventType = eventTypeOf(event.getType());
        if (eventType == null || !frameworkStarted.getAsBoolean()) {
            return;
        }
        try {
            Bundle bundle = event.getBundle();
            boolean module = bundle.getHeaders().get("Jahia-Module-Type") != null;
            eventLog.recordEvent(SecurityEvent.builder(eventType, EventNames.CATEGORY_MODULE, EventNames.SOURCE_OSGI)
                    .target(bundle.getSymbolicName())
                    .detail("version", String.valueOf(bundle.getVersion()))
                    .detail("bundleId", Long.toString(bundle.getBundleId()))
                    .detail("jahiaModule", Boolean.toString(module))
                    .build());
        } catch (RuntimeException | LinkageError e) {
            // The framework catches an exception of a listener: the event must be counted here.
            losses.lose("a change of a bundle", e);
        }
    }

    static String eventTypeOf(int bundleEventType) {
        switch (bundleEventType) {
            case BundleEvent.INSTALLED:
                return "MODULE_INSTALLED";
            case BundleEvent.STARTED:
                return "MODULE_STARTED";
            case BundleEvent.STOPPED:
                return "MODULE_STOPPED";
            case BundleEvent.UPDATED:
                return "MODULE_UPDATED";
            case BundleEvent.UNINSTALLED:
                return "MODULE_UNINSTALLED";
            default:
                return null;
        }
    }

    private static boolean isFrameworkStarted() {
        try {
            return FrameworkService.getInstance().isStarted();
        } catch (RuntimeException e) {
            return false;
        }
    }
}
