package org.jahia.community.securityeventlog.admin;

import org.jahia.community.securityeventlog.config.Settings;

/** The settings that the configuration service holds, and the file that they give. */
public final class StoredSettings {

    private final Settings settings;
    private final String logFile;

    StoredSettings(Settings settings, String logFile) {
        this.settings = settings;
        this.logFile = logFile;
    }

    public Settings getSettings() {
        return settings;
    }

    /** @return the path of the active log file, or null when no folder is known */
    public String getLogFile() {
        return logFile;
    }
}
