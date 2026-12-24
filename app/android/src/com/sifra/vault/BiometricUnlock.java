package com.sifra.vault;

import android.app.Activity;
import android.content.Context;
import android.hardware.biometrics.BiometricPrompt;
import android.os.CancellationSignal;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.AtomicFile;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.file.Files;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

final class BiometricUnlock {
    private static final String ALIAS = "sifra-biometric-unlock";
    private static final String DEVICE_ALIAS = "sifra-system-unlock";
    private static final int IV_BYTES = 12, KEY_BYTES = 32, TAG_BYTES = 16;

    interface Done { void use(byte[] key) throws Exception; }
    interface Failed { void show(String error); }

    static boolean enabled(Context context) { return file(context).getBaseFile().isFile(); }

    static CancellationSignal enable(Activity activity, byte[] key, Runnable done, Failed failed) throws Exception {
        return enable(activity, key, false, done, failed);
    }

    static boolean deviceAvailable(Context context) {
        return android.os.Build.VERSION.SDK_INT >= 30 && context.getSystemService(android.app.KeyguardManager.class).isDeviceSecure();
    }

    static CancellationSignal enrollDevice(Activity activity, Done done, Failed failed) throws Exception {
        byte[] key = new byte[KEY_BYTES];
        new java.security.SecureRandom().nextBytes(key);
        try {
            return enable(activity, key, true, () -> {
                try { done.use(key); }
                catch (Exception error) { failed.show(error.getMessage()); }
            }, failed);
        } catch (Exception error) {
            Arrays.fill(key, (byte) 0);
            throw error;
        }
    }

    static CancellationSignal enable(Activity activity, byte[] key, boolean device, Runnable done, Failed failed) throws Exception {
        KeyStore store = store();
        String alias = device ? DEVICE_ALIAS : ALIAS;
        if (store.containsAlias(alias)) store.deleteEntry(alias);
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        KeyGenParameterSpec.Builder settings = new KeyGenParameterSpec.Builder(alias,
            KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(!device);
        if (device) {
            if (!deviceAvailable(activity)) throw new IllegalStateException("Set up an Android screen lock first.");
            settings.setUserAuthenticationParameters(0, KeyProperties.AUTH_DEVICE_CREDENTIAL | KeyProperties.AUTH_BIOMETRIC_STRONG);
        }
        generator.init(settings.build());
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, generator.generateKey());
        return prompt(activity, device ? "Use Android screen lock" : "Enable biometric unlock", device, cipher, authenticated -> {
            AtomicFile file = device ? deviceFile(activity) : file(activity);
            byte[] encrypted = authenticated.doFinal(key);
            byte[] iv = authenticated.getIV();
            if (iv.length != IV_BYTES) throw new IllegalStateException("Unexpected Android Keystore IV.");
            FileOutputStream out = file.startWrite();
            try {
                out.write(iv);
                out.write(encrypted);
                file.finishWrite(out);
            } catch (Exception error) {
                file.failWrite(out);
                throw error;
            }
            done.run();
        }, failed, () -> Arrays.fill(key, (byte) 0));
    }

    static CancellationSignal unlock(Activity activity, Done done, Failed failed) throws Exception {
        return unlock(activity, false, done, failed);
    }

    static CancellationSignal unlock(Activity activity, boolean device, Done done, Failed failed) throws Exception {
        if (device && android.os.Build.VERSION.SDK_INT < 30) throw new IllegalStateException("System unlock requires Android 11 or later.");
        File path = (device ? deviceFile(activity) : file(activity)).getBaseFile();
        if (path.length() != IV_BYTES + KEY_BYTES + TAG_BYTES) throw new IllegalStateException("Biometric unlock must be set up again.");
        byte[] wrapped = Files.readAllBytes(path.toPath());
        SecretKey key = (SecretKey) store().getKey(device ? DEVICE_ALIAS : ALIAS, null);
        if (key == null) throw new IllegalStateException("Biometric unlock must be set up again.");
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BYTES * 8, wrapped, 0, IV_BYTES));
        return prompt(activity, "Unlock Sifra", device, cipher, authenticated -> {
            byte[] archiveKey = authenticated.doFinal(wrapped, IV_BYTES, wrapped.length - IV_BYTES);
            try { done.use(archiveKey); }
            finally { Arrays.fill(archiveKey, (byte) 0); }
        }, failed, () -> {});
    }

    static void clearDevice(Context context) throws Exception {
        store().deleteEntry(DEVICE_ALIAS);
        deviceFile(context).delete();
    }

    static void disable(Context context) throws Exception {
        KeyStore store = store();
        store.deleteEntry(ALIAS);
        file(context).delete();
    }

    private interface Authorized { void use(Cipher cipher) throws Exception; }

    private static CancellationSignal prompt(Activity activity, String title, boolean device, Cipher cipher,
                                               Authorized authorized, Failed failed, Runnable cleanup) {
        CancellationSignal cancel = new CancellationSignal();
        BiometricPrompt.Builder prompt = new BiometricPrompt.Builder(activity).setTitle(title);
        if (device) prompt.setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL |
            android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG);
        else prompt.setNegativeButton("Cancel", activity.getMainExecutor(), (dialog, which) -> cancel.cancel());
        prompt.build().authenticate(new BiometricPrompt.CryptoObject(cipher), cancel, activity.getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        try {
                            if (!cancel.isCanceled() && !activity.isFinishing()) authorized.use(result.getCryptoObject().getCipher());
                        } catch (Exception error) {
                            failed.show(error.getMessage());
                        } finally {
                            cleanup.run();
                        }
                    }

                    @Override public void onAuthenticationError(int code, CharSequence error) {
                        cleanup.run();
                        if (!cancel.isCanceled() && !activity.isFinishing()) failed.show(error.toString());
                    }
                });
        return cancel;
    }

    private static AtomicFile file(Context context) {
        return new AtomicFile(new File(context.getNoBackupFilesDir(), "biometric-key"));
    }

    private static AtomicFile deviceFile(Context context) {
        return new AtomicFile(new File(context.getNoBackupFilesDir(), "system-key"));
    }

    private static KeyStore store() throws Exception {
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        return store;
    }
}
