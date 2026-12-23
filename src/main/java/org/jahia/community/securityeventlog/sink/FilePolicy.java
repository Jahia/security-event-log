package org.jahia.community.securityeventlog.sink;

/** The limits of the log files and the permissions of each file. The object is immutable. */
public final class FilePolicy {

    /** Read and write for the user of Jahia, nothing for the others. */
    public static final String OWNER_ONLY = "rw-------";

    private final long maxFileBytes;
    private final int retentionDays;
    private final long maxTotalBytes;
    private final String permissions;

    /**
     * @param maxFileBytes  the size from which the active file is rotated
     * @param retentionDays the number of days that a rotated file is kept; 0 sets no limit of age
     * @param maxTotalBytes the largest total size of the rotated files; 0 sets no limit of size
     * @param permissions   the POSIX permissions of each file, such as rw-r-----
     */
    public FilePolicy(long maxFileBytes, int retentionDays, long maxTotalBytes, String permissions) {
        this.maxFileBytes = maxFileBytes;
        this.retentionDays = retentionDays;
        this.maxTotalBytes = maxTotalBytes;
        this.permissions = permissions;
    }

    public long getMaxFileBytes() {
        return maxFileBytes;
    }

    public int getRetentionDays() {
        return retentionDays;
    }

    public long getMaxTotalBytes() {
        return maxTotalBytes;
    }

    public String getPermissions() {
        return permissions;
    }
}
