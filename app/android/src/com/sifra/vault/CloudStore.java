package com.sifra.vault;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import org.json.JSONObject;
import org.json.JSONArray;

final class CloudStore {
    private static final String ALIAS = "sifra-cloud-configuration";
    private static final int IV_BYTES = 12;
    private final File path;

    CloudStore(Context context, File vault) {
        path = new File(new File(context.getNoBackupFilesDir(), "cloud"), vault.getName());
    }

    File baseline() { return new File(path, "baseline"); }
    boolean connected() { return new File(path, "connection").isFile(); }

    boolean readOnly() throws Exception { return connected() && read().getJSONObject("config").optBoolean("read_only"); }

    void requireWritable() throws Exception {
        if (readOnly()) throw new java.io.IOException("This cloud vault is read-only.");
    }

    static File pendingFile(Context context) {
        return new File(context.getNoBackupFilesDir(), "pending-cloud-backup");
    }

    static JSONArray pending(Context context) throws Exception {
        File file = pendingFile(context);
        return file.isFile() ? new JSONArray(new String(Files.readAllBytes(file.toPath()), StandardCharsets.UTF_8)) : new JSONArray();
    }

    static void complete(Context context, String identity) throws Exception {
        JSONArray pending = pending(context), remaining = new JSONArray();
        for (int i = 0; i < pending.length(); i++) {
            JSONObject item = pending.getJSONObject(i);
            if (!identity.equals(item.getJSONObject("vault").getString("id"))) remaining.put(item);
        }
        File target = pendingFile(context);
        if (remaining.length() == 0) { Files.deleteIfExists(target.toPath()); return; }
        AtomicFile file = new AtomicFile(target);
        FileOutputStream out = file.startWrite();
        try {
            out.write(remaining.toString().getBytes(StandardCharsets.UTF_8));
            file.finishWrite(out);
        } catch (Exception error) { file.failWrite(out); throw error; }
    }

    JSONObject read() throws Exception {
        byte[] ciphertext = Files.readAllBytes(new File(path, "connection").toPath());
        if (ciphertext.length <= IV_BYTES + 16 || ciphertext.length > 1024 * 1024) throw new IllegalStateException("Invalid cloud configuration.");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key(false), new GCMParameterSpec(128, ciphertext, 0, IV_BYTES));
        byte[] plain = cipher.doFinal(ciphertext, IV_BYTES, ciphertext.length - IV_BYTES);
        try { return new JSONObject(new String(plain, StandardCharsets.UTF_8)); }
        finally { Arrays.fill(plain, (byte) 0); }
    }

    void prepare() throws Exception { Files.createDirectories(path.toPath()); }

    void save(JSONObject state) throws Exception {
        prepare();
        state.put("lastSync", System.currentTimeMillis());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key(true));
        byte[] plain = state.toString().getBytes(StandardCharsets.UTF_8);
        byte[] encrypted;
        try { encrypted = cipher.doFinal(plain); }
        finally { Arrays.fill(plain, (byte) 0); }
        AtomicFile file = new AtomicFile(new File(path, "connection"));
        FileOutputStream out = file.startWrite();
        try {
            out.write(cipher.getIV());
            out.write(encrypted);
            file.finishWrite(out);
        } catch (Exception error) { file.failWrite(out); throw error; }
    }

    synchronized void disconnect() throws Exception {
        Files.deleteIfExists(new File(path, "connection").toPath());
        Files.deleteIfExists(baseline().toPath());
    }

    static synchronized void sync(CloudStore store, long session) throws Exception {
        if (!store.connected()) return;
        JSONObject request = store.read().put("baseline", store.baseline().getPath());
        store.saveSyncState(Core.cloud(session, "sync", request, null));
    }

    void saveSyncState(JSONObject state) throws Exception {
        String conflict = state.optString("syncConflict");
        state.remove("syncConflict");
        save(state);
        if (!conflict.isEmpty()) throw new java.io.IOException(conflict);
    }

    static synchronized JSONObject reviewCopies(CloudStore store, long session, boolean overwriteRotated) throws Exception {
        return Core.cloud(session, "reviewCopies", store.read().put("overwriteRotated", overwriteRotated), null);
    }

    static synchronized void chooseCopy(CloudStore store, long session, JSONObject choice, boolean useRemote,
                                        File savedCopy) throws Exception {
        JSONObject request = store.read().put("baseline", store.baseline().getPath())
            .put("useRemote", useRemote).put("savedCopy", savedCopy.getPath())
            .put("overwriteRotated", choice.optBoolean("overwriteRotated"));
        for (String key : new String[]{"localDigest", "remoteDigest", "fileID", "revision"}) request.put(key, choice.getString(key));
        store.save(Core.cloud(session, "chooseCopy", request, null));
    }

    static synchronized void recover(CloudStore store, long session, long pair, File vault, byte[] key,
                                     String words, String reply) throws Exception {
        JSONObject request = store.read().put("baseline", store.baseline().getPath())
            .put("path", vault.getPath()).put("deviceKey", Core.keyText(key)).put("words", words)
            .put("reply", reply).put("now", android.os.SystemClock.elapsedRealtime());
        store.save(Core.cloud(session, pair, "recoverRotated", request, null));
    }

    static synchronized void disconnect(CloudStore store) throws Exception {
        store.disconnect();
    }

    void rename(CloudStore destination) throws Exception {
        if (path.exists()) Files.move(path.toPath(), destination.path.toPath());
    }

    private static synchronized SecretKey key(boolean create) throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        SecretKey existing = (SecretKey) store.getKey(ALIAS, null);
        if (existing != null || !create) return existing;
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        generator.init(new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256).setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).build());
        return generator.generateKey();
    }
}
