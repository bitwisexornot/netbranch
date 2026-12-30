// Vault.java|client/android/app-integration/v6/src/main/java/io/netbranch/mobile/Vault.java|rev 6.1.0
package io.netbranch.mobile;

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.GCMParameterSpec;

/** One sealed record per installation. A missing wrapping key never permits recovery by regeneration. */
final class Vault {
    private static final String ALIAS = "netbranch.mobile.v6";
    private static final String STORE = "AndroidKeyStore";
    private final File root;
    private final AtomicFile record;

    Vault(File root) {
        this.root = root;
        record = new AtomicFile(new File(root, "admission.v6"));
    }

    private static void replace(AtomicFile file, byte[] data) throws IOException {
        FileOutputStream stream = file.startWrite();
        try {
            stream.write(data);
            stream.getFD().sync();
            file.finishWrite(stream);
        } catch (IOException e) {
            file.failWrite(stream);
            throw e;
        }
    }

    @SuppressWarnings("deprecation")
    private SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        if (!store.containsAlias(ALIAS)) {
            if (!create) throw new GeneralSecurityException("Key recovery required");
            KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
            generator.init(new KeyGenParameterSpec.Builder(ALIAS,
                    KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setKeySize(256).setRandomizedEncryptionRequired(true).build());
            generator.generateKey();
        }
        SecretKey key = (SecretKey) store.getKey(ALIAS, null);
        KeyInfo info = (KeyInfo) SecretKeyFactory.getInstance(key.getAlgorithm(), STORE)
                .getKeySpec(key, KeyInfo.class);
        boolean hardware = info.isInsideSecureHardware();
        if (!hardware) {
            Path approval = new File(root, "allow-software-wrap").toPath();
            byte[] expected = "approved\n".getBytes(StandardCharsets.US_ASCII);
            if (!Files.isRegularFile(approval, LinkOption.NOFOLLOW_LINKS)
                    || Files.size(approval) != expected.length
                    || !Arrays.equals(Files.readAllBytes(approval), expected)) {
                throw new GeneralSecurityException("Hardware wrapping required");
            }
        }
        replace(new AtomicFile(new File(root, "key-custody")),
                (hardware ? "hardware\n" : "software\n").getBytes(StandardCharsets.US_ASCII));
        return key;
    }

    private boolean exists() {
        return record.getBaseFile().exists() || new File(record.getBaseFile() + ".bak").exists();
    }

    synchronized byte[] load() throws Exception {
        if (!exists()) return new byte[0];
        byte[] data = record.readFully();
        if (data.length < 28 || data.length > 8220) throw new IOException("Invalid admission");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, data, 0, 12));
        cipher.updateAAD(ALIAS.getBytes(StandardCharsets.US_ASCII));
        return cipher.doFinal(data, 12, data.length - 12);
    }

    synchronized void save(byte[] data) throws Exception {
        if (data == null || data.length == 0) {
            record.delete();
            if (exists()) throw new IOException("Withdrawal pending");
            return;
        }
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key(!exists()));
            cipher.updateAAD(ALIAS.getBytes(StandardCharsets.US_ASCII));
            byte[] iv = cipher.getIV();
            if (iv.length != 12 || data.length > 8192) throw new GeneralSecurityException();
            byte[] sealed = cipher.doFinal(data);
            byte[] bytes = ByteBuffer.allocate(12 + sealed.length).put(iv).put(sealed).array();
            replace(record, bytes);
            if (!Arrays.equals(record.readFully(), bytes)) throw new IOException("State was not saved");
        } finally {
            Arrays.fill(data, (byte) 0);
        }
    }
}
