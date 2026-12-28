package org.jahia.community.securityeventlog.admin;

/** One value of an update that the module refuses. */
public final class SettingsError {

    private final String key;
    private final String item;

    SettingsError(String key, String item) {
        this.key = key;
        this.item = item;
    }

    /** @return the key whose value is not valid */
    public String getKey() {
        return key;
    }

    /** @return the entry of a list that is not valid, or null when the whole value is refused */
    public String getItem() {
        return item;
    }
}
