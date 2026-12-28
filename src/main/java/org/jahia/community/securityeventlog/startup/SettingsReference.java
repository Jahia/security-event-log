package org.jahia.community.securityeventlog.startup;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;

/**
 * What the module remembers of the settings of Jahia: the name of each setting and a keyed hash of its
 * value, never the value. The name is part of the hash, so two settings with the same value have two
 * different hashes. Immutable.
 */
final class SettingsReference {

    private static final String ALGORITHM = "HmacSHA256";
    private static final int KEY_BYTES = 32;
    private static final String FORMAT = "1";

    private static final String FORMAT_ENTRY = "format";
    private static final String KEY_ENTRY = "key";
    private static final String SETTING_PREFIX = "setting.";

    private final byte[] key;
    private final Map<String, byte[]> hashes;

    private SettingsReference(byte[] key, Map<String, byte[]> hashes) {
        this.key = key;
        this.hashes = hashes;
    }

    /** @return the reference of these settings, with a new random key */
    static SettingsReference of(Map<String, String> settings) {
        byte[] key = new byte[KEY_BYTES];
        new SecureRandom().nextBytes(key);
        return new SettingsReference(key, hash(key, settings));
    }

    /** @return the names of the settings that are not the same as in this reference */
    SettingsChanges changesTo(Map<String, String> settings) {
        Map<String, byte[]> current = hash(key, settings);
        List<String> added = new ArrayList<>();
        List<String> changed = new ArrayList<>();
        current.forEach((name, hash) -> {
            byte[] old = hashes.get(name);
            if (old == null) {
                added.add(name);
            } else if (!MessageDigest.isEqual(old, hash)) {
                changed.add(name);
            }
        });
        List<String> removed = new ArrayList<>(hashes.keySet());
        removed.removeAll(current.keySet());
        return new SettingsChanges(added, changed, removed);
    }

    /** @return the entries of the file that keeps this reference */
    Properties toProperties() {
        Base64.Encoder encoder = Base64.getEncoder();
        Properties entries = new Properties();
        entries.setProperty(FORMAT_ENTRY, FORMAT);
        entries.setProperty(KEY_ENTRY, encoder.encodeToString(key));
        hashes.forEach((name, hash) -> entries.setProperty(SETTING_PREFIX + name, encoder.encodeToString(hash)));
        return entries;
    }

    /**
     * @param entries the entries of the file
     * @throws IOException when an entry is absent or is not valid
     */
    static SettingsReference fromProperties(Properties entries) throws IOException {
        if (!FORMAT.equals(entries.getProperty(FORMAT_ENTRY))) {
            throw new IOException("The reference of the settings has an unknown format");
        }
        byte[] key = decode(entries.getProperty(KEY_ENTRY));
        Map<String, byte[]> hashes = new TreeMap<>();
        for (String entry : entries.stringPropertyNames()) {
            if (entry.startsWith(SETTING_PREFIX)) {
                hashes.put(entry.substring(SETTING_PREFIX.length()), decode(entries.getProperty(entry)));
            }
        }
        return new SettingsReference(key, hashes);
    }

    private static byte[] decode(String text) throws IOException {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(text == null ? "" : text);
        } catch (IllegalArgumentException e) {
            throw new IOException("An entry of the reference of the settings is not valid", e);
        }
        // The key and an HMAC-SHA256 have the same length.
        if (bytes.length != KEY_BYTES) {
            throw new IOException("An entry of the reference of the settings has a wrong length");
        }
        return bytes;
    }

    private static Map<String, byte[]> hash(byte[] key, Map<String, String> settings) {
        try {
            Mac mac = Mac.getInstance(ALGORITHM);
            mac.init(new SecretKeySpec(key, ALGORITHM));
            Map<String, byte[]> hashes = new TreeMap<>();
            settings.forEach((name, value) -> {
                mac.update(name.getBytes(StandardCharsets.UTF_8));
                mac.update((byte) 0);
                hashes.put(name, mac.doFinal(value.getBytes(StandardCharsets.UTF_8)));
            });
            return hashes;
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Java has no " + ALGORITHM, e);
        }
    }
}
