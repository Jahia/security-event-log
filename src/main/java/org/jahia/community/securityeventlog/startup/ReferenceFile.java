package org.jahia.community.securityeventlog.startup;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Optional;
import java.util.Properties;
import java.util.regex.Pattern;

/** The file that keeps the reference of the settings of one Jahia node between two starts. */
final class ReferenceFile {

    private static final Pattern UNSAFE_IN_A_NAME = Pattern.compile("[^A-Za-z0-9._-]");
    private static final int MAX_NODE_LENGTH = 100;
    private static final String NO_NODE = "standalone";

    private final Path file;

    /**
     * @param folder the folder of the file; it is created when it is absent
     * @param node   the identifier of the Jahia node, or null. Nodes can share the folder
     */
    ReferenceFile(Path folder, String node) {
        this.file = folder.resolve("jahia-settings-" + nameOf(node) + ".properties");
    }

    private static String nameOf(String node) {
        if (node == null || node.isEmpty()) {
            return NO_NODE;
        }
        String name = UNSAFE_IN_A_NAME.matcher(node).replaceAll("_");
        return name.length() > MAX_NODE_LENGTH ? name.substring(0, MAX_NODE_LENGTH) : name;
    }

    Path getPath() {
        return file;
    }

    /**
     * @return the reference, or empty when there is no file
     * @throws IOException when the file cannot be read, or does not hold a reference
     */
    Optional<SettingsReference> read() throws IOException {
        if (Files.exists(file) && !Files.isRegularFile(file)) {
            // The read of a pipe or of a device might never end.
            throw new IOException("The reference of the settings is not a file");
        }
        Properties entries = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            entries.load(in);
        } catch (NoSuchFileException e) {
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            throw new IOException("The reference of the settings is not a properties file", e);
        }
        return Optional.of(SettingsReference.fromProperties(entries));
    }

    /**
     * Replaces the file, in one step where the disk can do it: a stop of Jahia then leaves the old file
     * or the new one, never a part.
     */
    void write(SettingsReference reference) throws IOException {
        if (!Files.isDirectory(file.getParent())) {
            // Java 11 refuses to "create" a link to a folder that exists.
            Files.createDirectories(file.getParent());
        }
        // On a POSIX system, only the user of Jahia can read a temporary file.
        Path temporary = Files.createTempFile(file.getParent(), "jahia-settings-", ".tmp");
        try {
            try (OutputStream out = Files.newOutputStream(temporary)) {
                reference.toProperties().store(out, "Security Event Log: keyed hashes of the settings of the last start");
            }
            move(temporary);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }

    private void move(Path temporary) throws IOException {
        try {
            Files.move(temporary, file, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(temporary, file, StandardCopyOption.REPLACE_EXISTING);
        }
    }
}
