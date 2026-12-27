package com.sifra.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Intent;
import android.content.res.ColorStateList;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.net.Uri;
import android.os.Bundle;
import android.os.Handler;
import android.os.PersistableBundle;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.text.TextUtils;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.ImageButton;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.PopupMenu;
import android.widget.ScrollView;
import android.widget.SeekBar;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.Locale;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.stream.IntStream;
import org.json.JSONArray;
import org.json.JSONObject;

public final class MainActivity extends Activity {
    private static final String[] FIELD_LABELS = {"Text", "Password", "Secret", "Paragraph", "Link", "Email", "One-time code"};
    private static final String[] FIELD_KINDS = {"Text", "Secret", "Sensitive", "Multiline", "Url", "Email", "OneTimeCode"};
    private static final int IMPORT = 1;
    private static final int IMPORT_ENTRIES = 2;
    private static final int BACKUP = 3;
    private static final int RESTORE_BACKUP = 4;
    private static final int EXPORT_JSON = 5;
    private static final int EXPORT_VAULT = 6;
    private static final int PAIR = 7;
    private static final int PAIR_ROTATED = 701;
    private static final String CLOUD_KEY_CHANGED = "The vault key changed. Use its Recovery Words or pair with a device that can open it.";
    private final java.util.Set<File> changedVaultKeys = new java.util.HashSet<>();
    private View vaultSettingsScreen;
    private EditText entrySearch;
    private View entrySearchBox;
    private boolean searchAllFields;
    private Action refreshVisibleEntries;
    private static final int CLOUD = 8;
    private static final int SCAN_WORDS = 9, LOAD_WORDS = 10, SCAN_TOTP = 11;
    private static final long MAX_VAULT_BYTES = 64L * 1024 * 1024;
    private int backgroundColor, surfaceColor, accentColor, textColor;
    private FlowView.Theme appearance;
    private boolean crtGlitch;
    private Typeface interfaceFont, headingFont, codeFont;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final Handler ticks = new Handler(android.os.Looper.getMainLooper());
    private final Handler syncTimer = new Handler(android.os.Looper.getMainLooper());
    private final Runnable syncTick = new Runnable() {
        @Override public void run() {
            syncCloud(false);
            if (canSyncCurrentVault()) syncTimer.postDelayed(this, 30_000);
        }
    };
    private final Handler idleTimer = new Handler(android.os.Looper.getMainLooper());
    private final Runnable autoLock = this::lock;
    private final Handler clipboardTimer = new Handler(android.os.Looper.getMainLooper());
    private final Runnable clearClipboard = this::clearCopiedValue;
    private String copiedValueID;
    private long clipboardDeadline;
    private boolean syncing;
    private boolean syncAgain;
    private byte[] multiKey;
    private ScrollView activeScroll;
    private int swipeTab = -1;
    private boolean swipeAll, swipeFromTop;
    private boolean swipeInList;
    private float downX, downY;
    private final ExecutorService iconsWorker = Executors.newSingleThreadExecutor();
    private LinearLayout body, toolbar, screen;
    private FrameLayout canvas;
    private File directory;
    private File vault;
    private File exportSource;
    private long session;
    private boolean foreground;
    private android.os.CancellationSignal biometricPrompt;
    private boolean busy;
    private boolean interruptedUnlock;
    private String progressTitle;
    private Action back;
    private AlertDialog dialog;
    private Runnable returnToRecoveryWords;

    @FunctionalInterface
    private interface Action { void run() throws Exception; }
    private interface RecoveredWords { void show(String words); }
    private RecoveredWords wordsReceiver;
    private RecoveredWords totpReceiver;

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        if (android.os.Build.VERSION.SDK_INT >= 33) {
            getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
                android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::onBackPressed);
        }
        updateTypefaces();
        theme(FlowView.selectedTheme(this));
        updateLauncherIcon(appearance);
        crtGlitch = getPreferences(MODE_PRIVATE).getBoolean("crtGlitch", true);
        directory = new File(getNoBackupFilesDir(), "vaults");
        if (state != null) {
            String pending = state.getString("exportSource");
            if (pending != null) exportSource = new File(state.getBoolean("exportConflictCopy") ? cloudCopiesDirectory() : directory, pending);
        }
        attempt(() -> {
            Core.run(0, "configure", new File(getNoBackupFilesDir(), "vault-keys").getPath(), "");
            home();
        });
    }

    @Override protected void onStart() {
        super.onStart();
        foreground = true;
        if (busy) progress(progressTitle);
        else if (returnToRecoveryWords != null) returnToRecoveryWords.run();
    }

    @Override protected void onSaveInstanceState(Bundle state) {
        super.onSaveInstanceState(state);
        if (exportSource != null) {
            state.putString("exportSource", exportSource.getName());
            state.putBoolean("exportConflictCopy", cloudCopiesDirectory().equals(exportSource.getParentFile()));
        }
    }

    @Override protected void onStop() {
        foreground = false;
        if (biometricPrompt != null) biometricPrompt.cancel();
        interruptedUnlock = true;
        // A share target may stop this Activity again after the chooser closes.
        Runnable restore = returnToRecoveryWords;
        lock();
        returnToRecoveryWords = restore;
        super.onStop();
    }

    @Override protected void onDestroy() {
        worker.shutdown();
        iconsWorker.shutdown();
        super.onDestroy();
    }

    private void lock() {
        auditTimer.removeCallbacks(auditTick);
        if (multiKey != null) {
            try { Core.run(0, "pausePasswordAudit", Core.keyText(multiKey)); }
            catch (Exception ignored) {}
        }
        auditSnapshots.clear();
        renderAudit = null;
        auditReport = new JSONObject();
        auditError = false;
        syncTimer.removeCallbacks(syncTick);
        idleTimer.removeCallbacks(autoLock);
        if (dialog != null) dialog.dismiss();
        Core.close(session);
        if (multiKey != null) Arrays.fill(multiKey, (byte) 0);
        multiKey = null;
        session = 0;
        vault = null;
        if (!busy) home();
    }

    @Override public void onBackPressed() {
        if (busy || (dialog != null && dialog.isShowing())) return;
        if (back != null) attempt(back);
        else if (session != 0) lock();
        else super.onBackPressed();
    }

    @Override public void onUserInteraction() {
        super.onUserInteraction();
        noteActivity();
    }

    private void noteActivity() {
        idleTimer.removeCallbacks(autoLock);
        int minutes = getPreferences(MODE_PRIVATE).getInt("autoLockMinutes", 2);
        if (foreground && session != 0 && minutes > 0) idleTimer.postDelayed(autoLock, minutes * 60_000L);
    }

    @Override public boolean dispatchTouchEvent(android.view.MotionEvent event) {
        if (event.getActionMasked() == android.view.MotionEvent.ACTION_DOWN
            && entrySearch != null && entrySearch.hasFocus()) {
            android.graphics.Rect bounds = new android.graphics.Rect();
            if (entrySearchBox.getGlobalVisibleRect(bounds) && !bounds.contains((int) event.getRawX(), (int) event.getRawY())) {
                dismissEntrySearch();
            }
        }
        if (swipeTab >= 0 && activeScroll != null && !busy) {
            if (event.getActionMasked() == android.view.MotionEvent.ACTION_DOWN) {
                downX = event.getX();
                downY = event.getY();
                android.graphics.Rect bounds = new android.graphics.Rect();
                swipeInList = activeScroll.getGlobalVisibleRect(bounds) && bounds.contains((int) event.getRawX(), (int) event.getRawY());
                swipeFromTop = !activeScroll.canScrollVertically(-1);
            } else if (swipeInList && event.getActionMasked() == android.view.MotionEvent.ACTION_UP) {
                float x = event.getX() - downX, y = event.getY() - downY;
                int next = swipeTab + (x < 0 ? 1 : -1);
                boolean switchTab = Math.abs(x) > dp(76) && Math.abs(x) > Math.abs(y) * 1.5 && next >= 0 && next <= 3;
                boolean refresh = swipeFromTop && y > dp(90) && y > Math.abs(x) * 1.5;
                if (switchTab || refresh) {
                    android.view.MotionEvent cancel = android.view.MotionEvent.obtain(event);
                    cancel.setAction(android.view.MotionEvent.ACTION_CANCEL);
                    super.dispatchTouchEvent(cancel);
                    cancel.recycle();
                    noteActivity();
                    if (switchTab) attempt(() -> entries(next, swipeAll));
                    else syncCloud(true);
                    return true;
                }
            }
        }
        return super.dispatchTouchEvent(event);
    }

    private void dismissEntrySearch() {
        if (entrySearch == null || !entrySearch.hasFocus()) return;
        getSystemService(android.view.inputmethod.InputMethodManager.class)
            .hideSoftInputFromWindow(entrySearch.getWindowToken(), 0);
        entrySearch.clearFocus();
    }

    private void home() {
        page("Sifra", null);
        if (!busy && canRestoreBackup()) {
            attempt(() -> {
                if (Boolean.TRUE.equals(Core.run(0, "resetEmptyArchive", directory.getPath()))) {
                    BiometricUnlock.disable(this);
                }
            });
        }
        File[] files = localVaults();
        boolean welcome = files.length == 0;
        toolbarIcon(android.R.drawable.ic_menu_preferences, "Settings", this::settings);
        if (welcome) {
            body.setGravity(Gravity.CENTER);
            LinearLayout.LayoutParams size = new LinearLayout.LayoutParams(dp(236), dp(176));
            size.bottomMargin = dp(26);
            body.addView(accessLogo(), size);
        } else {
            addSectionHeading(body, "Vaults");
            Arrays.sort(files, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
            for (File file : files) navigationRow(title(file), android.R.drawable.ic_lock_lock,
                () -> credentials(file, null, false));
        }
        navigationRow("Create a vault", android.R.drawable.ic_input_add, () -> credentials(null, null, false));
        navigationRow("Open a vault", android.R.drawable.ic_menu_agenda, this::openVaultSources);
        if (canRestoreBackup()) {
            navigationRow("Restore backup", android.R.drawable.ic_menu_revert, () -> chooseDocument(RESTORE_BACKUP));
        }
        if (welcome) attempt(() -> pendingCloudActions(CloudStore.pending(this)));
        navigationRow("Import from another password manager", android.R.drawable.ic_menu_upload, this::importFormats);
    }

    private void importFormats() {
        importFormats(this::home);
    }

    private void importFormats(Action returnToSettings) {
        page("Import passwords", returnToSettings);
        body.addView(secondary("Export an unencrypted file from your password manager in one of these formats. Sifra will import its entries into a new vault."));
        addSectionHeading(body, "Supported formats");
        for (String format : new String[] {
            "1Password (.1pux)", "Bitwarden (JSON)", "Apple Passwords (CSV)",
            "NordPass (CSV)", "Keeper (JSON)", "Proton Pass (ZIP or CSV)",
            "LastPass (CSV)", "Enpass (JSON)", "Password Safe (CSV)", "Sifra (JSON export)"
        }) {
            body.addView(label(format, 16));
        }
        primary("Choose export file", () -> chooseDocument(IMPORT_ENTRIES));
    }

    private void openVaultSources() {
        openVaultSources(this::home);
    }

    private void openVaultSources(Action returnToSettings) {
        page("Open vault", returnToSettings);
        navigationRow("This device", android.R.drawable.ic_menu_agenda, () -> chooseDocument(IMPORT));
        navigationRow("Dropbox", android.R.drawable.ic_menu_upload, () -> openCloudSource("dropbox"));
        navigationRow("S3-compatible storage", android.R.drawable.ic_menu_upload, () -> openCloudSource("s3"));
    }

    private void openCloudSource(String provider) {
        startActivityForResult(new Intent(this, CloudActivity.class).putExtra("provider", provider), CLOUD);
    }

    private View accessLogo() {
        int resource = getResources().getIdentifier("sifra_brand", "drawable", getPackageName());
        android.graphics.drawable.Drawable mark = getDrawable(resource).mutate();
        boolean glitch = crtGlitch
            && android.animation.ValueAnimator.areAnimatorsEnabled();
        return new View(this) {
            private static final long GLITCH_INTERVAL_MS = 4500;
            private static final long GLITCH_DURATION_MS = 740;
            private long firstBurst;

            @Override protected void onDraw(Canvas canvas) {
                int size = getHeight();
                int left = (getWidth() - size) / 2;
                mark.setBounds(left, 0, left + size, size);
                long now = System.currentTimeMillis();
                long phase = Math.floorMod(now, GLITCH_INTERVAL_MS);
                long untilNext = GLITCH_INTERVAL_MS - phase;
                if (firstBurst == 0) firstBurst = now + untilNext;
                if (!glitch || now < firstBurst || phase >= GLITCH_DURATION_MS) {
                    drawChannel(canvas, accentColor, 0, 0, 255);
                    if (glitch) postInvalidateDelayed(untilNext);
                    return;
                }
                postInvalidateDelayed(32);
                int frame = (int) (phase * 30 / 1000);
                int threshold = frame % 7 == 0 || frame % 7 == 3 ? 10 : 5;
                int bandCount = 24;
                for (int band = 0; band < bandCount; band++) {
                    int signal = (frame * 13 + band * 7 + frame * band * 3) % 17;
                    if (signal == 0) continue;
                    float y = getHeight() * (band / (float) bandCount);
                    float bottom = getHeight() * ((band + 1) / (float) bandCount);
                    canvas.save();
                    canvas.clipRect(0, y, getWidth(), bottom);
                    if (signal < threshold) {
                        float shift = size * (((signal + frame * 11 + band * 3) % 19) - 9) / 80f;
                        drawChannel(canvas, accentColor, shift, 0, 255);
                        drawChannel(canvas, 0xffff3e9b, shift - size * 0.035f, 0, 190);
                        drawChannel(canvas, 0xff25cbff, shift + size * 0.04f, 0, 190);
                    } else {
                        drawChannel(canvas, accentColor, 0, 0, 255);
                    }
                    canvas.restore();
                }
            }

            private void drawChannel(Canvas canvas, int color, float dx, float dy, int alpha) {
                canvas.save();
                canvas.translate(dx, dy);
                mark.setColorFilter(new android.graphics.LightingColorFilter(color, 0));
                mark.setAlpha(alpha);
                mark.draw(canvas);
                canvas.restore();
            }
        };
    }

    private void chooseDocument(int request) {
        boolean exporting = request == BACKUP || request == EXPORT_JSON || request == EXPORT_VAULT;
        Intent intent = new Intent(exporting ? Intent.ACTION_CREATE_DOCUMENT : Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType(request == EXPORT_JSON ? "application/json" : exporting ? "application/octet-stream" : "*/*");
        if (request == BACKUP) intent.putExtra(Intent.EXTRA_TITLE, "Sifra Backup.sifrabackup");
        if (request == EXPORT_JSON) intent.putExtra(Intent.EXTRA_TITLE, title(exportSource) + ".json");
        if (request == EXPORT_VAULT) intent.putExtra(Intent.EXTRA_TITLE, exportSource.getName());
        startActivityForResult(intent, request);
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (request == SCAN_TOTP) {
            RecoveredWords receiver = totpReceiver;
            totpReceiver = null;
            if (receiver != null) receiver.show(result == RESULT_OK && data != null ? data.getStringExtra("code") : null);
            return;
        }
        if (request == SCAN_WORDS || request == LOAD_WORDS) {
            RecoveredWords receiver = wordsReceiver;
            wordsReceiver = null;
            if (receiver == null) return;
            if (result != RESULT_OK || data == null) { receiver.show(""); return; }
            String[] words = {""};
            background("Reading QR code", () -> {
                String code = request == SCAN_WORDS ? data.getStringExtra("code") : PairingActivity.decodeDocument(this, data.getData());
                if (code == null || code.length() > 256 || !Boolean.TRUE.equals(Core.run(0, "validRecoveryQR", code))) {
                    throw new IOException("Invalid Sifra Recovery Words QR code.");
                }
                words[0] = code.substring("sifra:recovery:1:".length());
            }, () -> receiver.show(words[0]), () -> receiver.show(""));
            return;
        }
        if (request == PAIR_ROTATED) {
            if (result == RESULT_OK) {
                if (data != null && data.hasExtra("vault")) {
                    changedVaultKeys.remove(new File(directory, data.getStringExtra("vault")));
                }
                lock();
            }
            return;
        }
        if (request == PAIR || request == CLOUD) {
            home();
            return;
        }
        File selected = exportSource;
        if (request == EXPORT_JSON || request == EXPORT_VAULT) exportSource = null;
        if (result != RESULT_OK || data == null || data.getData() == null) return;
        if (request == IMPORT || request == IMPORT_ENTRIES) credentials(null, data.getData(), request == IMPORT_ENTRIES);
        if (request == BACKUP || request == RESTORE_BACKUP) backupForm(data.getData(), request == BACKUP);
        if ((request == EXPORT_JSON || request == EXPORT_VAULT) && selected != null) {
            exportForm(selected, data.getData(), request == EXPORT_JSON);
        }
    }

    private void credentials(File existing, Uri source, boolean importEntries) {
        credentials(existing, source, importEntries, "", "");
    }

    private void credentials(File existing, Uri source, boolean importEntries, String restoredName, String restoredWords) {
        boolean device = deviceMode();
        boolean newVault = existing == null;
        page(newVault ? (importEntries ? "Import vault" : source == null ? "Create vault" : "Open vault file") : title(existing), this::home);
        if (newVault && source == null) body.addView(label("Your private password vault.", 16));
        if (!newVault) {
            LinearLayout.LayoutParams size = new LinearLayout.LayoutParams(dp(220), dp(160));
            size.gravity = android.view.Gravity.CENTER_HORIZONTAL;
            body.addView(accessLogo(), size);
        }
        EditText name = newVault ? input("Vault name", restoredName, false) : null;
        boolean definePassword = newVault && !new File(getNoBackupFilesDir(), "vault-keys").exists();
        android.widget.Switch requirePassword = null;
        if (definePassword && BiometricUnlock.deviceAvailable(this)) {
            requirePassword = new android.widget.Switch(this);
            requirePassword.setText(source == null ? "Require master password" : "Define master password");
            requirePassword.setTextColor(textColor);
            requirePassword.setMinHeight(dp(48));
            body.addView(requirePassword);
        }
        final android.widget.Switch require = requirePassword;
        EditText password = device ? null : input(definePassword ? "Master password (at least 8 characters)" : "Master password", "", true);
        EditText confirmation = definePassword ? input("Confirm master password", "", true) : null;
        if (require != null) {
            password.setVisibility(View.GONE);
            confirmation.setVisibility(View.GONE);
            require.setOnCheckedChangeListener((view, checked) -> {
                password.setText("");
                confirmation.setText("");
                password.setVisibility(checked ? View.VISIBLE : View.GONE);
                confirmation.setVisibility(checked ? View.VISIBLE : View.GONE);
            });
        }
        EditText recovery = source == null || importEntries ? null : input("Recovery Words", restoredWords, true);
        boolean creatingVault = newVault && (source == null || importEntries);
        primary(creatingVault ? "Continue" : "Unlock", () -> {
            String secret = password == null ? "" : password.getText().toString();
            String words = recovery == null ? "" : recovery.getText().toString().trim();
            boolean createDevice = require != null && !require.isChecked();
            if (definePassword && !createDevice && (secret.codePointCount(0, secret.length()) < 8 ||
                !secret.contentEquals(confirmation.getText()))) {
                throw new IOException("Enter matching master passwords with at least 8 characters.");
            }
            if (recovery != null && words.isEmpty()) throw new IOException("Enter the vault’s Recovery Words.");
            File file = newVault ? vaultFile(name.getText().toString()) : existing;
            if (newVault && file.exists()) throw new IOException("A vault already uses that name.");
            if (password != null) password.setText("");
            if (confirmation != null) confirmation.setText("");
            if (recovery != null) recovery.setText("");
            Action retry = () -> credentials(existing, source, importEntries);
            NewVaultAction proceed = phrase -> {
                if (device) {
                    useDevice(key -> open(file, "", source, words, newVault, importEntries, key.clone(), false, retry, phrase));
                } else if (createDevice) {
                    enrollDevice(key -> open(file, "", source, words, newVault, importEntries, key.clone(), true, retry, phrase));
                } else {
                    open(file, secret, source, words, newVault, importEntries, null, false, retry, phrase);
                }
            };
            if (creatingVault) showNewVaultWords(file, (String) Core.run(0, "generateWords"), retry, proceed, false);
            else proceed.run("");
        });
        if (recovery != null) {
            button("Load Recovery Words QR", () -> {
                String chosenName = name.getText().toString();
                loadWords(words -> credentials(existing, source, importEntries, chosenName, words));
            });
            button("Get access from another device", () -> {
                File target = vaultFile(name.getText().toString());
                if (target.exists()) throw new IOException("A vault already uses that name.");
                startActivityForResult(new Intent(this, PairingActivity.class).setData(source)
                    .addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                    .putExtra("file", target.getName()), PAIR);
            });
        }
        if (existing != null && !device && BiometricUnlock.enabled(this)) {
            button("Use biometrics", () -> biometricPrompt = BiometricUnlock.unlock(this, key -> {
                byte[] copy = key.clone();
                long[] opened = {0};
                interruptedUnlock = false;
                background("Opening vault", () -> {
                    try { opened[0] = Core.unlock(existing.getPath(), copy); }
                    finally { Arrays.fill(copy, (byte) 0); }
                }, () -> { scheduleSync(); entries(1); }, () -> credentials(existing, null, false), () -> {
                    if (isDestroyed() || !foreground || interruptedUnlock) {
                        Core.close(opened[0]);
                        return false;
                    }
                    if (opened[0] != 0) {
                        session = opened[0];
                        vault = existing;
                    }
                    return true;
                });
            }, message -> showError(new IOException(message))));
        }
    }

    private void loadWords(RecoveredWords receiver) {
        show(new AlertDialog.Builder(this).setTitle("Load Recovery Words QR")
            .setItems(new String[]{"Camera", "Local file"}, (dialog, option) -> {
                wordsReceiver = receiver;
                if (option == 0) startActivityForResult(new Intent(this, QrScannerActivity.class)
                    .putExtra("prefix", "sifra:recovery:1:"), SCAN_WORDS);
                else startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                    .putExtra(Intent.EXTRA_MIME_TYPES, new String[]{"image/*", "application/pdf"}), LOAD_WORDS);
            }).setNegativeButton("Cancel", null));
    }

    private boolean deviceMode() {
        try { return Core.deviceMode(); } catch (Exception error) { return false; }
    }

    private void useDevice(BiometricUnlock.Done action) throws Exception {
        biometricPrompt = BiometricUnlock.unlock(this, true, action, message -> showError(new IOException(message)));
    }

    private void enrollDevice(BiometricUnlock.Done action) throws Exception {
        biometricPrompt = BiometricUnlock.enrollDevice(this, action, message -> showError(new IOException(message)));
    }

    private File vaultFile(String name) throws IOException {
        String clean = name.trim();
        if (clean.isEmpty() || clean.length() > 80 || clean.startsWith(".") ||
            clean.codePoints().anyMatch(c -> Character.isISOControl(c) || "/\\:<>|\"?*".indexOf(c) >= 0)) {
            throw new IOException("Choose a vault name without slashes or control characters.");
        }
        return new File(directory, clean + ".vault");
    }

    private interface NewVaultAction { void run(String words) throws Exception; }

    private void showNewVaultWords(File file, String words, Action back, NewVaultAction create, boolean confirmed) {
        boolean resumingShare = returnToRecoveryWords != null;
        page("Recovery Words", back);
        body.addView(label("Vault: " + title(file), 18));
        body.addView(secondary("Save these 24 Recovery Words to recover this vault."));
        android.widget.CheckBox saved = new android.widget.CheckBox(this);
        Runnable restore = () -> showNewVaultWords(file, words, back, create, saved.isChecked());
        if (resumingShare) returnToRecoveryWords = restore;
        recoveryWordsActions(words, () -> {
            shareRecoveryWordsPdf(file, words);
            returnToRecoveryWords = restore;
        });
        saved.setText("I saved the Recovery Words");
        saved.setChecked(confirmed);
        body.addView(saved);
        primary("Continue", () -> {
            if (!saved.isChecked()) throw new IOException("Save the Recovery Words first.");
            returnToRecoveryWords = null;
            create.run(words);
        });
    }

    private void open(File file, String password, Uri source, String words, boolean creating, boolean importEntries,
                      byte[] key, boolean initialize, Action retry, String newWords) {
        busy = true;
        interruptedUnlock = false;
        progress("Opening vault");
        worker.execute(() -> {
            long opened = 0;
            Exception failure = null;
            File temporary = null;
            boolean installed = false;
            String report = null;
            try {
                String encoded = key == null ? "" : Core.keyText(key);
                if (initialize) Core.run(0, "deviceSetup", UUID.randomUUID().toString().replace("-", ""), encoded);
                if (importEntries) {
                    try (android.os.ParcelFileDescriptor input = getContentResolver().openFileDescriptor(source, "r")) {
                        if (input == null) throw new IOException("Could not open the export file.");
                        report = (String) Core.run(0, key == null ? "importEntries" : "deviceImportEntries",
                            file.getPath(), key == null ? password : encoded, Integer.toString(input.getFd()), newWords);
                    }
                    opened = key == null ? Core.unlock(file.getPath(), password, "") : Core.unlock(file.getPath(), key);
                } else if (source != null) {
                    temporary = File.createTempFile("import-", ".tmp", getCacheDir());
                    copyDocument(source, temporary);
                    Core.run(0, "checkImport", temporary.getPath(), directory.getPath());
                    opened = key == null ? Core.unlock(temporary.getPath(), password, words) : Core.unlock(temporary.getPath(), key, words);
                    if (file.exists() || !temporary.renameTo(file)) {
                        throw new IOException("Could not save the imported vault.");
                    }
                    installed = true;
                    Core.run(opened, "retarget", file.getPath(), "");
                } else if (creating) {
                    Core.run(0, key == null ? "create" : "deviceCreate", file.getPath(), key == null ? password : encoded, newWords);
                }
                if (source == null) opened = key == null ? Core.unlock(file.getPath(), password, "") : Core.unlock(file.getPath(), key);
            } catch (Exception error) {
                Core.close(opened);
                opened = 0;
                if (installed && !file.delete()) {
                    failure = new IOException("Could not remove the failed import. " + error.getMessage(), error);
                } else {
                    failure = error;
                }
            } finally {
                if (key != null) Arrays.fill(key, (byte) 0);
                if (temporary != null && temporary.exists()) temporary.delete();
            }
            long handle = opened;
            Exception error = failure;
            String importReport = report;
            runOnUiThread(() -> {
                busy = false;
                if (isDestroyed() || !foreground || interruptedUnlock) {
                    Core.close(handle);
                    if (!isDestroyed()) home();
                } else if (error != null) {
                    attempt(retry);
                    showError(error);
                } else {
                    session = handle;
                    vault = file;
                    attempt(() -> entries(1));
                    unlockGlitch();
                    scheduleSync();
                    if (importReport != null) attempt(() -> offerOpenedVaultIcons(importReport));
                    else if (source != null) attempt(() -> offerOpenedVaultIcons(null));
                }
            });
        });
    }

    private void copyDocument(Uri source, File destination) throws IOException {
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Could not create the vault folder.");
        try (InputStream input = getContentResolver().openInputStream(source);
             FileOutputStream output = new FileOutputStream(destination)) {
            if (input == null) throw new IOException("Could not open the vault file.");
            byte[] buffer = new byte[8192];
            long total = 0;
            for (int count; (count = input.read(buffer)) != -1;) {
                total += count;
                if (total > MAX_VAULT_BYTES) throw new IOException("The file exceeds 64 MiB.");
                output.write(buffer, 0, count);
            }
            output.getFD().sync();
        }
    }

    private void progress(String title) {
        progressTitle = title;
        page(title, null);
        body.addView(new android.widget.ProgressBar(this));
    }

    private enum SettingsTab { APP, VAULT, ABOUT }

    private void settingsPage(SettingsTab selected, int filter) {
        page("Settings", session == 0 ? this::home : () -> entries(filter));
        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(8), 0, dp(8), 0);
        screen.addView(tabs, screen.indexOfChild(activeScroll));
        String[] names = {"App settings", "Vault settings", "About"};
        for (SettingsTab tab : SettingsTab.values()) {
            LinearLayout item = column();
            tabs.addView(item, new LinearLayout.LayoutParams(0, -2, 1));
            Button button = actionButton(item, names[tab.ordinal()], () -> {
                switch (tab) {
                    case APP: settings(filter); break;
                    case VAULT: vaultSettings(filter); break;
                    case ABOUT: aboutSettings(filter); break;
                }
            }, false);
            button.setGravity(Gravity.CENTER);
            button.setTextSize(14);
            button.setPadding(dp(4), 0, dp(4), 0);
            button.setSelected(tab == selected);
            if (tab == selected) button.setTextColor(accentColor);
            button.setEnabled(tab != SettingsTab.VAULT || (session != 0 && vault != null));
            View indicator = new View(this);
            indicator.setBackgroundColor(tab == selected ? accentColor : 0x337f9286);
            item.addView(indicator, new LinearLayout.LayoutParams(-1, dp(2)));
        }
    }

    private void aboutSettings(int filter) {
        settingsPage(SettingsTab.ABOUT, filter);
        LinearLayout settings = body;
        String repository = "https://github.com/emanuelelongo/sifra";
        body = section(settings, "Sifra Password Manager");
        try {
            android.content.pm.PackageInfo info = getPackageManager().getPackageInfo(getPackageName(), 0);
            body.addView(secondary("Version " + info.versionName + " (build " + info.versionCode + ")"));
        } catch (android.content.pm.PackageManager.NameNotFoundException ignored) {
            body.addView(secondary("Version information is unavailable."));
        }
        body.addView(secondary("Source-available"));
        button("Sifra website", () -> startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse("https://sifra.0x7f.it/"))));
        button("Apache License 2.0 with Commons Clause v1.0",
            () -> startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(repository + "/blob/main/LICENSE"))));
        button("Source code", () -> startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(repository))));

        body = section(settings, "Apps & extensions");
        String release = repository + "/releases/latest";
        String[][] links = {
            {"Desktop app", release},
            {"iPhone & iPad app (TestFlight)", "https://testflight.apple.com/join/2zebeyUk"},
            {"Android app (APK)", release + "/download/Sifra-Android-arm64-debug.apk"},
            {"Chrome & Brave extension", release + "/download/Sifra-Chrome-Extension.zip"},
            {"Firefox extension", release + "/download/Sifra-Firefox-Extension.zip"},
            {"Browser extension setup", "https://sifra.0x7f.it/guide/sign-in/#browser-extensions"}
        };
        for (String[] link : links) {
            button(link[0], () -> startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(link[1]))));
        }

        body = section(settings, "Security algorithms");
        try {
            JSONArray algorithms = (JSONArray) Core.run(0, "aboutAlgorithms");
            for (int i = 0; i < algorithms.length(); i++) {
                JSONObject algorithm = algorithms.getJSONObject(i);
                TextView heading = label(algorithm.getString("title"), 16);
                heading.setTypeface(headingFont);
                heading.setAccessibilityHeading(true);
                body.addView(heading);
                body.addView(secondary(algorithm.getString("detail")));
            }
        } catch (Exception error) {
            body.addView(secondary("Security information is unavailable."));
        }
    }

    private void settings() { settings(1); }

    private void settings(int filter) {
        settingsPage(SettingsTab.APP, filter);
        LinearLayout settings = body;
        body = section(settings, "Appearance");
        FlowView.Theme[] themes = FlowView.Theme.values();
        String[] names = Arrays.stream(themes).map(theme -> theme.label).toArray(String[]::new);
        button("Theme · " + appearance.label, () ->
            show(new AlertDialog.Builder(this).setTitle("Theme")
                .setSingleChoiceItems(names, appearance.ordinal(), (dialog, option) -> {
                    dialog.dismiss();
                    chooseTheme(themes[option]);
                }).setNegativeButton("Cancel", null)));
        boolean mono = FlowView.monoEnabled(this);
        button("Font · " + (mono ? "Mono" : "Classic"), () ->
            show(new AlertDialog.Builder(this).setTitle("Font")
                .setSingleChoiceItems(new String[]{"Classic", "Mono"}, mono ? 1 : 0, (dialog, option) -> {
                    dialog.dismiss();
                    FlowView.setMonoEnabled(this, option == 1);
                    updateTypefaces();
                    settings();
                }).setNegativeButton("Cancel", null)));
        android.widget.Switch glitch = new android.widget.Switch(this);
        glitch.setText("CRT glitch");
        glitch.setChecked(crtGlitch);
        glitch.setOnCheckedChangeListener((view, enabled) -> {
            crtGlitch = enabled;
            getPreferences(MODE_PRIVATE).edit().putBoolean("crtGlitch", enabled).apply();
            canvas.getChildAt(0).invalidate();
        });
        glitch.setMinHeight(dp(48));
        body.addView(glitch);
        android.widget.Switch icons = new android.widget.Switch(this);
        icons.setText("Download website icons");
        icons.setChecked(iconsEnabled());
        icons.setMinHeight(dp(48));
        body.addView(icons);
        body.addView(secondary("Try to download icons from the link provided on each entry"));
        icons.setOnCheckedChangeListener((view, enabled) -> {
            getPreferences(MODE_PRIVATE).edit().putBoolean("websiteIcons", enabled).apply();
            if (enabled && localVaults().length > 0) {
                show(new AlertDialog.Builder(this).setTitle("Download all website icons?")
                    .setMessage("Sifra will contact the websites linked in your vaults in the background.")
                    .setNegativeButton("Skip", null)
                    .setPositiveButton("Download", (dialog, button) -> downloadIconsForm()));
            }
        });
        body = section(settings, "Security");
        int[] minutes = {1, 2, 5, 10, 15, 0};
        String[] times = {"1 minute", "2 minutes", "5 minutes", "10 minutes", "15 minutes", "Never while open"};
        int selectedTimeout = getPreferences(MODE_PRIVATE).getInt("autoLockMinutes", 2);
        int selectedIndex = 0;
        for (int i = 0; i < minutes.length; i++) if (minutes[i] == selectedTimeout) selectedIndex = i;
        int index = selectedIndex;
        button("Auto-lock after " + times[index], () -> show(new AlertDialog.Builder(this).setTitle("Auto-lock after")
            .setSingleChoiceItems(times, index, (dialog, option) -> {
                getPreferences(MODE_PRIVATE).edit().putInt("autoLockMinutes", minutes[option]).apply();
                dialog.dismiss();
                settings();
            }).setNegativeButton("Cancel", null)));
        int[] seconds = {30, 180, 900, 1800, 3600, 0};
        String[] durations = {"30 sec", "3 min", "15 min", "30 min", "1h", "Never"};
        int savedSeconds = getPreferences(MODE_PRIVATE).getInt("clipboardClearSeconds", 30);
        int expiration = IntStream.range(0, seconds.length).filter(i -> seconds[i] == savedSeconds).findFirst().orElse(-1);
        String duration = expiration < 0 ? savedSeconds + " sec" : durations[expiration];
        button("Clear clipboard after · " + duration, () -> show(new AlertDialog.Builder(this)
            .setTitle("Clear clipboard after")
            .setSingleChoiceItems(durations, expiration, (dialog, option) -> {
                getPreferences(MODE_PRIVATE).edit().putInt("clipboardClearSeconds", seconds[option]).apply();
                dialog.dismiss();
                settings();
            }).setNegativeButton("Cancel", null)));
        android.content.SharedPreferences security = getSharedPreferences("security", MODE_PRIVATE);
        android.widget.Switch hybrid = new android.widget.Switch(this);
        hybrid.setText("Use X-Wing for pairing");
        hybrid.setChecked(security.getBoolean("hybridPairing", false));
        hybrid.setMinHeight(dp(48));
        hybrid.setOnCheckedChangeListener((view, enabled) -> security.edit().putBoolean("hybridPairing", enabled).apply());
        body.addView(hybrid);
        body.addView(secondary("Experimental. Denser QR codes may be harder to scan than with X25519 (default)."));
        File[] local = localVaults();
        JSONArray pending;
        try { pending = CloudStore.pending(this); }
        catch (Exception error) { pending = new JSONArray(); showError(error); }
        if (local.length > 0) {
            if (deviceMode()) button("Define master password", this::definePassword);
            else {
                button("Change master password", this::changePassword);
                if (BiometricUnlock.deviceAvailable(this)) button("Remove master password", this::removePassword);
                button(BiometricUnlock.enabled(this) ? "Disable biometric unlock" : "Enable biometric unlock", () -> {
                    if (BiometricUnlock.enabled(this)) {
                        BiometricUnlock.disable(this);
                        settings();
                    } else enableBiometrics();
                });
            }
        }
        body = section(settings, "AutoFill");
        button("Set up Password AutoFill", () -> startActivity(new Intent(android.provider.Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE,
            Uri.parse("package:" + getPackageName()))));
        if (android.os.Build.VERSION.SDK_INT >= 34) {
            button("Set up passkeys", () -> startActivity(new Intent("android.settings.CREDENTIAL_PROVIDER")));
        }
        body = section(settings, "Backup");
        if (local.length > 0 || pending.length() > 0) {
            button("Create backup", () -> chooseDocument(BACKUP));
        }
        button("Restore backup", () -> {
            if (!canRestoreBackup()) {
                throw new IOException("Restore requires an empty Sifra installation.");
            }
            chooseDocument(RESTORE_BACKUP);
        });
        pendingCloudActions(pending);
        File[] unlinked = unlinkedVaults();
        if (local.length + unlinked.length > 0) {
            body = section(settings, "Vaults");
            File[] files = Arrays.copyOf(local, local.length + unlinked.length);
            System.arraycopy(unlinked, 0, files, local.length, unlinked.length);
            Arrays.sort(files, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
            for (File file : files) {
                boolean linked = directory.equals(file.getParentFile());
                String status = vaultStatus(file, linked);
                button(title(file) + "\n" + status, () -> vaultActions(file, linked));
            }
        }
        File[] copies = cloudCopiesDirectory().listFiles((dir, name) -> name.endsWith(".vault"));
        if (copies != null && copies.length > 0) {
            body = section(settings, "Saved cloud conflict copies");
            Arrays.sort(copies, Comparator.comparing(File::lastModified).reversed());
            for (File file : copies) button(title(file), () -> show(new AlertDialog.Builder(this).setTitle(title(file))
                .setItems(new String[]{"Export encrypted vault", "Delete permanently"}, (dialog, option) -> attempt(() -> {
                    if (option == 0) {
                        exportSource = file;
                        chooseDocument(EXPORT_VAULT);
                    } else confirm("Delete this saved copy?", "Delete permanently", () -> {
                        Files.delete(file.toPath());
                        settings(filter);
                    });
                })).setNegativeButton("Cancel", null)));
        }
    }

    private void pendingCloudActions(JSONArray pending) {
        for (int i = 0; i < pending.length(); i++) {
            JSONObject item = pending.optJSONObject(i);
            button("Restore " + item.optJSONObject("vault").optString("name"), () -> startActivityForResult(
                new Intent(this, CloudActivity.class).putExtra("pending", item.toString()), CLOUD));
        }
    }

    private void offerOpenedVaultIcons(String report) throws Exception {
        JSONArray entries = ((JSONObject) Core.run(session, "entries")).getJSONArray("entries");
        java.util.Set<String> sites = new java.util.HashSet<>();
        for (int i = 0; i < entries.length(); i++) {
            String site = website(entries.getJSONObject(i));
            if (!site.isEmpty()) sites.add(site);
        }
        if (report == null && sites.isEmpty()) return;
        LinearLayout content = new LinearLayout(this);
        content.setOrientation(LinearLayout.VERTICAL);
        content.setPadding(dp(24), dp(12), dp(24), 0);
        if (report != null) {
            content.addView(label("• " + report.replace("\n", "\n• "), 16));
            if (!sites.isEmpty()) {
                View divider = new View(this);
                divider.setBackgroundColor(accentColor & 0x40ffffff);
                LinearLayout.LayoutParams line = new LinearLayout.LayoutParams(-1, dp(1));
                line.topMargin = dp(8);
                line.bottomMargin = dp(8);
                content.addView(divider, line);
            }
        }
        AlertDialog.Builder prompt = new AlertDialog.Builder(this)
            .setTitle(report == null ? "Download website icons?" : "Import complete").setView(content);
        if (sites.isEmpty()) prompt.setPositiveButton("Done", null);
        else {
            if (report != null) content.addView(label("Download website icons in the background?", 16));
            content.addView(label("This contacts the linked websites.", 14));
            prompt.setNegativeButton("Skip", null);
            prompt.setPositiveButton(iconsEnabled() ? "Download" : "Enable and download", (dialog, button) -> {
                getPreferences(MODE_PRIVATE).edit().putBoolean("websiteIcons", true).apply();
                iconsWorker.execute(() -> {
                    for (String site : sites) {
                        if (!iconsEnabled()) break;
                        try { Core.run(0, "faviconDownload", site, iconDirectory()); }
                        catch (Exception ignored) {}
                    }
                    runOnUiThread(() -> {
                        if (!isDestroyed() && foreground && refreshVisibleEntries != null) attempt(refreshVisibleEntries);
                    });
                });
            });
        }
        show(prompt);
    }

    private boolean iconsEnabled() {
        return getPreferences(MODE_PRIVATE).getBoolean("websiteIcons", false);
    }

    private String iconDirectory() { return new File(getCacheDir(), "website-icons").getPath(); }

    private void downloadIconsForm() {
        page("Download website icons", this::settings);
        boolean device = deviceMode();
        EditText password = device ? null : input("Master password", "", true);
        primary("Download", () -> {
            if (device) useDevice(key -> downloadIcons("", key.clone()));
            else downloadIcons(password.getText().toString(), null);
            settings();
        });
    }

    private void downloadIcons(String password, byte[] key) {
        iconsWorker.execute(() -> {
            try {
                java.util.Set<String> websites = new java.util.HashSet<>();
                for (File file : localVaults()) {
                    long session = key == null ? Core.unlock(file.getPath(), password, "") : Core.unlock(file.getPath(), key);
                    try {
                        JSONArray entries = ((JSONObject) Core.run(session, "entries")).getJSONArray("entries");
                        for (int i = 0; i < entries.length(); i++) websites.add(website(entries.getJSONObject(i)));
                    } finally { Core.close(session); }
                }
                for (String site : websites) {
                    if (!iconsEnabled()) break;
                    if (!site.isEmpty()) Core.run(0, "faviconDownload", site, iconDirectory());
                }
            } catch (Exception error) {
                runOnUiThread(() -> { if (!isDestroyed() && foreground) showError(error); });
            } finally { if (key != null) Arrays.fill(key, (byte) 0); }
        });
    }

    private static String website(JSONObject entry) {
        JSONArray sections = entry.optJSONArray("sections");
        for (int i = 0; i < sections.length(); i++) {
            JSONArray fields = sections.optJSONObject(i).optJSONArray("fields");
            for (int j = 0; j < fields.length(); j++) {
                JSONObject field = fields.optJSONObject(j);
                if (field.optString("kind").equals("Url") && !field.optString("value").isEmpty()) return field.optString("value");
            }
        }
        return "";
    }

    private void definePassword() {
        page("Define master password", this::settings);
        EditText first = input("New master password", "", true);
        EditText second = input("Confirm master password", "", true);
        primary("Save", () -> {
            String password = first.getText().toString();
            if (!password.contentEquals(second.getText()) || password.codePointCount(0, password.length()) < 8) {
                throw new IOException("Enter matching master passwords with at least 8 characters.");
            }
            useDevice(key -> {
                String encoded = Core.keyText(key);
                background("Updating master password", () -> {
                    Core.run(0, "deviceDefinePassword", encoded, password);
                    BiometricUnlock.clearDevice(this);
                }, this::settings, this::definePassword);
            });
        });
    }

    private void removePassword() {
        page("Remove master password", this::settings);
        EditText password = input("Current master password", "", true);
        primary("Use Android screen lock", () -> {
            String secret = password.getText().toString();
            enrollDevice(key -> {
                String encoded = Core.keyText(key);
                background("Updating vault security", () -> {
                    try { Core.run(0, "deviceSetup", UUID.randomUUID().toString().replace("-", ""), encoded, secret); }
                    catch (Exception error) { BiometricUnlock.clearDevice(this); throw error; }
                    if (BiometricUnlock.enabled(this)) BiometricUnlock.disable(this);
                }, this::settings, this::removePassword);
            });
        });
    }

    private void enableBiometrics() {
        page("Enable biometric unlock", this::settings);
        EditText password = input("Master password", "", true);
        primary("Continue", () -> {
            String secret = password.getText().toString();
            byte[][] archive = {null};
            background("Checking master password", () -> {
                String key = (String) Core.run(0, "archiveKey", secret);
                archive[0] = android.util.Base64.decode(key, android.util.Base64.DEFAULT);
            }, () -> {
                try {
                    biometricPrompt = BiometricUnlock.enable(this, archive[0], this::settings,
                        message -> { enableBiometrics(); showError(new IOException(message)); });
                } catch (Exception error) {
                    Arrays.fill(archive[0], (byte) 0);
                    enableBiometrics();
                    throw error;
                }
            }, this::enableBiometrics, () -> {
                boolean active = !isDestroyed() && foreground;
                if (!active && archive[0] != null) Arrays.fill(archive[0], (byte) 0);
                return active;
            });
        });
    }

    private void updateTypefaces() {
        interfaceFont = FlowView.typeface(this, false);
        headingFont = FlowView.typeface(this, true);
        codeFont = FlowView.monoEnabled(this) ? interfaceFont : Typeface.MONOSPACE;
    }

    private void chooseTheme(FlowView.Theme selected) {
        getSharedPreferences("appearance", MODE_PRIVATE).edit()
            .putBoolean("paperTheme", selected == FlowView.Theme.PAPER).apply();
        FlowView.applyAppearance(this, selected);
        theme(selected);
        updateLauncherIcon(selected);
        settings();
    }

    private void updateLauncherIcon(FlowView.Theme selected) {
        String enabled = selected == FlowView.Theme.PAPER ? ".PaperLauncher"
            : selected == FlowView.Theme.AMBER ? ".AmberLauncher" : ".PhosphorLauncher";
        android.content.pm.PackageManager packages = getPackageManager();
        int keep = android.content.pm.PackageManager.DONT_KILL_APP;
        android.content.ComponentName active = new android.content.ComponentName(this, getPackageName() + enabled);
        if (packages.getComponentEnabledSetting(active) != android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
            packages.setComponentEnabledSetting(active, android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_ENABLED, keep);
        }
        for (String alias : new String[]{".PhosphorLauncher", ".AmberLauncher", ".PaperLauncher"}) {
            if (alias.equals(enabled)) continue;
            android.content.ComponentName other = new android.content.ComponentName(this, getPackageName() + alias);
            if (packages.getComponentEnabledSetting(other) != android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED) {
                packages.setComponentEnabledSetting(other, android.content.pm.PackageManager.COMPONENT_ENABLED_STATE_DISABLED, keep);
            }
        }
    }

    private void theme(FlowView.Theme selected) {
        appearance = selected;
        backgroundColor = selected.background;
        surfaceColor = selected.surface;
        accentColor = selected.accent;
        textColor = selected.text;
        FlowView.setBarColors(this, selected);
    }

    private void unlockGlitch() {
        if (!crtGlitch ||
            !android.animation.ValueAnimator.areAnimatorsEnabled()) return;
        View screen = body;
        android.animation.ObjectAnimator translation = android.animation.ObjectAnimator.ofFloat(screen,
            View.TRANSLATION_X, 0, dp(9), -dp(6), dp(3), 0);
        android.animation.ObjectAnimator alpha = android.animation.ObjectAnimator.ofFloat(screen,
            View.ALPHA, 1, 0.80f, 0.94f, 0.88f, 1);
        android.animation.AnimatorSet animation = new android.animation.AnimatorSet();
        animation.playTogether(translation, alpha);
        animation.setDuration(240);
        animation.start();
    }

    private File[] localVaults() {
        File[] files = directory.listFiles((dir, name) -> name.endsWith(".vault"));
        return files == null ? new File[0] : files;
    }

    private boolean canRestoreBackup() {
        try {
            String[] copies = cloudCopiesDirectory().list((dir, name) -> name.endsWith(".vault"));
            return localVaults().length == 0 && unlinkedVaults().length == 0 &&
                (copies == null || copies.length == 0) && CloudStore.pending(this).length() == 0;
        }
        catch (Exception error) { return false; }
    }

    private File[] unlinkedVaults() {
        File[] files = new File(directory, "unlinked").listFiles((dir, name) -> name.endsWith(".vault"));
        return files == null ? new File[0] : files;
    }

    private String vaultStatus(File file, boolean linked) {
        if (!file.canRead()) return "Unavailable";
        try { Core.run(0, "vaultInfo", file.getPath()); }
        catch (Exception error) { return "Unsupported format"; }
        return linked ? (new CloudStore(this, file).connected() ? "Cloud sync" : "Device only") : "Unlinked";
    }

    private void vaultActions(File file, boolean linked) {
        page(title(file), this::settings);
        String status = vaultStatus(file, linked);
        body.addView(label(status, 16));
        boolean available = !status.equals("Unavailable") && !status.equals("Unsupported format");
        if (linked) {
            actionButton(body, "Unlock vault", () -> credentials(file, null, false), false).setEnabled(available);
            button("Unlink vault", () -> confirm("Unlink vault?", "Unlink", () -> unlinkVault(file)));
            return;
        }
        actionButton(body, "Relink vault", () -> {
            Core.run(0, "checkImport", file.getPath(), directory.getPath());
            Files.move(file.toPath(), new File(directory, file.getName()).toPath());
            home();
        }, false).setEnabled(available);
        actionButton(body, "Permanently delete vault", () -> confirm("Delete unlinked vault permanently?", "Delete", () -> {
            Files.delete(file.toPath());
            home();
        }), false).setEnabled(file.isFile());
    }

    private void backupForm(Uri uri, boolean create) {
        page(create ? "Create backup" : "Restore backup", this::settings);
        boolean device = create && deviceMode();
        EditText current = create && !device ? input("Master password", "", true) : null;
        EditText passphrase = input("Backup passphrase", "", true);
        EditText confirmation = create ? input("Confirm backup passphrase", "", true) : null;
        if (!create) body.addView(label("The backup passphrase unlocks the restored vaults.", 14));
        primary(create ? "Save backup" : "Restore backup", () -> {
            String password = passphrase.getText().toString();
            String master = current == null ? "" : current.getText().toString();
            if (create && (password.codePointCount(0, password.length()) < 12 ||
                !password.contentEquals(confirmation.getText()))) {
                throw new IOException("Enter matching backup passphrases with at least 12 characters.");
            }
            if (device) useDevice(key -> runBackup(uri, create, Core.keyText(key), password, true));
            else runBackup(uri, create, master, password, false);
        });
    }

    private void runBackup(Uri uri, boolean create, String master, String password, boolean device) {
            background(create ? "Creating backup" : "Restoring backup", () -> {
                File temporary = File.createTempFile("backup-", ".tmp", getCacheDir());
                try {
                    if (create) {
                        if (!temporary.delete()) throw new IOException("Could not prepare the backup file.");
                        Files.createDirectories(directory.toPath());
                        JSONObject bundle = new JSONObject().put("directory", directory.getPath()).put("device", device)
                            .put("cloud", backupCloudLocations(master, device));
                        Core.run(0, "backupBundle", bundle.toString(), temporary.getPath(), master, password);
                        try (InputStream input = new java.io.FileInputStream(temporary);
                             OutputStream output = getContentResolver().openOutputStream(uri, "wt")) {
                            if (output == null) throw new IOException("Could not open the backup destination.");
                            byte[] buffer = new byte[8192];
                            for (int count; (count = input.read(buffer)) != -1;) output.write(buffer, 0, count);
                        }
                    } else {
                        copyDocument(uri, temporary);
                        if (unlinkedVaults().length != 0 || CloudStore.pending(this).length() != 0) {
                            throw new IOException("Restore requires an empty Sifra installation.");
                        }
                        Core.run(0, "restoreBackup", temporary.getPath(), directory.getPath(), password,
                            CloudStore.pendingFile(this).getPath());
                        if (BiometricUnlock.enabled(this)) BiometricUnlock.disable(this);
                    }
                } finally {
                    if (temporary.exists()) temporary.delete();
                }
            }, create ? this::settings : this::home, () -> backupForm(uri, create));
    }

    private JSONArray backupCloudLocations(String master, boolean device) throws Exception {
        JSONArray locations = CloudStore.pending(this);
        for (File file : localVaults()) {
            CloudStore connection = new CloudStore(this, file);
            if (!connection.connected()) continue;
            synchronized (CloudStore.class) {
                JSONObject request = connection.read().put("path", file.getPath())
                    .put("baseline", connection.baseline().getPath()).put(device ? "deviceKey" : "password", master);
                JSONObject state = Core.cloud("sync", request, null);
                connection.save(state);
                JSONObject config = state.getJSONObject("config");
                String provider = config.getString("provider");
                JSONObject location;
                if (provider.equals("dropbox")) {
                    location = new JSONObject().put("provider", provider).put("filename", config.getString("remote_name"))
                        .put("dropbox_folder", config.opt("dropbox_folder"));
                } else {
                    location = new JSONObject(config.getJSONObject("s3").toString())
                        .put("provider", provider).put("key", config.getString("remote_file_id"));
                }
                JSONObject vault = new JSONObject().put("id", Core.run(0, "vaultInfo", file.getPath()))
                    .put("filename", file.getName()).put("name", title(file));
                locations.put(new JSONObject().put("vault", vault).put("location", location));
            }
        }
        return locations;
    }

    private void changePassword() {
        page("Change master password", this::settings);
        EditText current = input("Current master password", "", true);
        EditText replacement = input("New master password", "", true);
        EditText confirmation = input("Confirm master password", "", true);
        primary("Save", () -> {
            String old = current.getText().toString(), password = replacement.getText().toString();
            if (!password.contentEquals(confirmation.getText())) throw new IOException("The passwords don’t match.");
            background("Updating master password", () -> {
                Core.run(0, "changePassword", old, password);
                if (BiometricUnlock.enabled(this)) BiometricUnlock.disable(this);
            },
                this::settings, this::changePassword);
        });
    }

    private void background(String title, Action operation, Action success, Action retry) {
        background(title, operation, success, retry, () -> !isDestroyed() && foreground);
    }

    private void background(String title, Action operation, Action success, Action retry,
                            java.util.function.BooleanSupplier finish) {
        busy = true;
        progress(title);
        worker.execute(() -> {
            Exception failure = null;
            try { operation.run(); } catch (Exception error) { failure = error; }
            Exception error = failure;
            runOnUiThread(() -> {
                busy = false;
                boolean active = finish.getAsBoolean();
                if (isDestroyed()) return;
                if (!active) home();
                else if (error == null) attempt(success);
                else { attempt(retry); showError(error); }
            });
        });
    }

    private Object core(String operation, String first, String second) throws Exception {
        boolean writes = operation.equals("save") || operation.equals("delete") ||
            operation.equals("deleteEntries") || operation.equals("restore");
        if (vault != null && writes) {
            new CloudStore(this, vault).requireWritable();
        }
        Object value = Core.run(session, operation, first, second);
        if (writes) scheduleSync();
        return value;
    }

    private void scheduleSync() {
        syncTimer.removeCallbacks(syncTick);
        if (canSyncCurrentVault()) syncTimer.postDelayed(syncTick, 800);
    }

    private boolean canSyncCurrentVault() {
        return foreground && session != 0 && vault != null && !changedVaultKeys.contains(vault)
            && new CloudStore(this, vault).connected();
    }

    private void syncChangedVaults(java.util.Collection<File> sources) {
        if (sources.contains(vault)) scheduleSync();
        if (multiKey == null) return;
        ArrayList<File> others = new ArrayList<>();
        for (File source : sources) {
            if (!source.equals(vault) && !changedVaultKeys.contains(source)
                && new CloudStore(this, source).connected()) others.add(source);
        }
        if (others.isEmpty()) return;
        byte[] key = multiKey.clone();
        worker.execute(() -> {
            try {
                for (File source : others) {
                    long handle = 0;
                    try {
                        handle = Core.unlock(source.getPath(), key);
                        CloudStore.sync(new CloudStore(this, source), handle);
                    } catch (Exception error) {
                        if (CLOUD_KEY_CHANGED.equals(error.getMessage())) {
                            runOnUiThread(() -> changedVaultKeys.add(source));
                        }
                    } finally { Core.close(handle); }
                }
            } finally { Arrays.fill(key, (byte) 0); }
        });
    }

    private void syncCloud(boolean manual) {
        if (!canSyncCurrentVault()) return;
        if (syncing) {
            syncAgain = true;
            return;
        }
        File selected = vault;
        CloudStore store = new CloudStore(this, selected);
        if (!store.connected()) return;
        long snapshot = Core.cloneSession(session);
        if (snapshot == 0) return;
        long previousTime = selected.lastModified();
        long previousSize = selected.length();
        syncing = true;
        worker.execute(() -> {
            Exception failure = null;
            try { CloudStore.sync(store, snapshot); }
            catch (Exception error) { failure = error; }
            finally { Core.close(snapshot); }
            Exception error = failure;
            runOnUiThread(() -> {
                syncing = false;
                if (isDestroyed() || !foreground) return;
                if (error != null && CLOUD_KEY_CHANGED.equals(error.getMessage())) {
                    boolean newlyDetected = changedVaultKeys.add(selected);
                    if (selected.equals(vault) && newlyDetected) {
                        if (screen == vaultSettingsScreen) vaultSettings(1);
                        show(new AlertDialog.Builder(this).setTitle("Vault key changed")
                            .setMessage(CLOUD_KEY_CHANGED)
                            .setPositiveButton("Recover changed key", (dialog, button) -> recoverCloudKey(selected, 1, ""))
                            .setNegativeButton("Later", null));
                    }
                } else if (manual && error != null && selected.equals(vault) &&
                    ("The cloud vault was replaced.".equals(error.getMessage()) ||
                     "Vault recovery changed on both devices. Resolve the recovery conflict before syncing.".equals(error.getMessage()) ||
                     "The cloud vault is read-only and this device has local changes.".equals(error.getMessage()))) {
                    reviewCloudCopies(selected, 1);
                } else if (manual && error != null) showError(error);
                else if (error == null && selected.equals(vault)) {
                    if (refreshVisibleEntries != null
                        && (selected.lastModified() != previousTime || selected.length() != previousSize)) {
                        attempt(refreshVisibleEntries);
                    }
                    if (manual) {
                        if (screen == vaultSettingsScreen) vaultSettings(1);
                        android.widget.Toast.makeText(this, "Sync complete", android.widget.Toast.LENGTH_SHORT).show();
                    }
                }
                if (syncAgain) {
                    syncAgain = false;
                    scheduleSync();
                }
            });
        });
    }

    private final Handler auditTimer = new Handler(android.os.Looper.getMainLooper());
    private final java.util.Set<String> auditRescans = new java.util.HashSet<>();
    private final java.util.Map<File, AuditSnapshot> auditSnapshots = new java.util.HashMap<>();
    private JSONObject auditReport = new JSONObject();
    private boolean auditError;
    private Runnable renderAudit;
    private final Runnable auditTick = this::refreshPasswordAudit;
    private boolean auditLoading;

    private static final class AuditSnapshot {
        final String id;
        final long modified;
        final long length;
        final JSONArray entries;
        final JSONObject subtitles;
        AuditSnapshot(String id, long modified, long length, JSONObject data) throws Exception {
            this.id = id;
            this.modified = modified;
            this.length = length;
            this.entries = data.getJSONArray("entries");
            this.subtitles = data.getJSONObject("subtitles");
        }
    }

    private boolean checksCompromisedPasswords(String id) {
        return getSharedPreferences("passwordAudit", MODE_PRIVATE).getBoolean(id, false);
    }

    private void refreshPasswordAudit() {
        if (session == 0 || !foreground || multiKey == null || auditLoading) return;
        auditTimer.removeCallbacks(auditTick);
        byte[] currentKey = multiKey;
        byte[] readKey = currentKey.clone();
        File[] files = localVaults();
        java.util.Map<File, AuditSnapshot> cached = new java.util.HashMap<>(auditSnapshots);
        auditLoading = true;
        worker.execute(() -> {
            java.util.Map<File, AuditSnapshot> refreshed = new java.util.HashMap<>();
            try {
                for (File file : files) {
                    long modified = file.lastModified(), length = file.length();
                    AuditSnapshot previous = cached.get(file);
                    if (previous != null && previous.modified == modified && previous.length == length) {
                        refreshed.put(file, previous);
                        continue;
                    }
                    try {
                        long handle = Core.unlock(file.getPath(), readKey);
                        try {
                            JSONObject data = (JSONObject) Core.run(handle, "entries");
                            String id = (String) Core.run(0, "vaultInfo", file.getPath());
                            refreshed.put(file, new AuditSnapshot(id, modified, length, data));
                        } finally {
                            Core.close(handle);
                        }
                    } catch (Exception ignored) {}
                }
            } finally {
                Arrays.fill(readKey, (byte) 0);
                runOnUiThread(() -> {
                    auditLoading = false;
                    if (session == 0 || !foreground || multiKey == null) return;
                    if (multiKey != currentKey) {
                        auditTimer.post(auditTick);
                        return;
                    }
                    auditSnapshots.clear();
                    auditSnapshots.putAll(refreshed);
                    updateAuditReport();
                    auditTimer.postDelayed(auditTick, 1000);
                });
            }
        });
    }

    private void updateAuditReport() {
        if (multiKey == null) return;
        JSONArray sources = new JSONArray();
        boolean wasError = auditError;
        try {
            for (AuditSnapshot snapshot : auditSnapshots.values()) {
                sources.put(new JSONObject().put("id", snapshot.id)
                    .put("enabled", checksCompromisedPasswords(snapshot.id))
                    .put("rescan", auditRescans.contains(snapshot.id)).put("entries", snapshot.entries));
            }
            String cache = new File(getFilesDir(), "password-audit").getPath();
            JSONObject next;
            try {
                next = (JSONObject) Core.run(0, "passwordAudit", cache, Core.keyText(multiKey), sources.toString());
                for (AuditSnapshot snapshot : auditSnapshots.values()) auditRescans.remove(snapshot.id);
                auditError = false;
            } catch (Exception error) {
                auditError = true;
                for (int i = 0; i < sources.length(); i++) sources.getJSONObject(i).put("enabled", false);
                next = (JSONObject) Core.run(0, "passwordAudit", cache + ".offline", Core.keyText(multiKey), sources.toString());
            }
            boolean changed = wasError != auditError || !auditReport.toString().equals(next.toString());
            auditReport = next;
            if (changed && swipeTab == 3 && renderAudit != null) renderAudit.run();
        } catch (Exception error) {
            auditError = true;
        }
    }

    private static boolean auditContains(JSONArray matches, String vault, String entry) {
        if (matches == null) return false;
        for (int i = 0; i < matches.length(); i++) {
            if (entry == null) {
                if (vault.equals(matches.optString(i))) return true;
            } else {
                JSONObject finding = matches.optJSONObject(i);
                if (finding != null && vault.equals(finding.optString("vault"))
                    && entry.equals(finding.optString("entry"))) return true;
            }
        }
        return false;
    }

    private void renderPasswordAudit(LinearLayout results, ArrayList<EntryRow> items, boolean all, String[] terms,
                                     boolean fields, Comparator<EntryRow> order) {
        File scope = all ? null : vault;
        ArrayList<EntryRow> reuseItems = new ArrayList<>(items);
        if (scope != null) {
            for (java.util.Map.Entry<File, AuditSnapshot> snapshot : auditSnapshots.entrySet()) {
                File source = snapshot.getKey();
                if (scope.equals(source) || !source.isFile()) continue;
                JSONArray entries = snapshot.getValue().entries;
                for (int i = 0; i < entries.length(); i++) {
                    JSONObject entry = entries.optJSONObject(i);
                    if (entry != null) reuseItems.add(new EntryRow(source, entry,
                        snapshot.getValue().subtitles.optString(entry.optString("id"))));
                }
            }
            reuseItems.sort(order);
        }
        Action returnToAudit = () -> {
            if (scope != null && !scope.equals(vault)) switchVault(scope);
            entries(3, all);
        };
        String[] keys = {"compromised", "weak", "reused_groups"};
        String[] empty = {"No compromised passwords found", "No weak passwords found", "No reused passwords found"};
        ArrayList<LinearLayout> headers = new ArrayList<>();
        for (int section = 0; section < keys.length; section++) {
            LinearLayout header = auditHeader(section);
            LinearLayout.LayoutParams headerLayout = new LinearLayout.LayoutParams(-1, -2);
            headerLayout.setMargins(0, dp(section == 0 ? 6 : 12), 0, dp(6));
            results.addView(header, headerLayout);
            headers.add(header);
            int before = results.getChildCount();
            if (section == 0) {
                File[] scoped = all ? localVaults() : new File[]{vault};
                ArrayList<File> disabled = new ArrayList<>();
                boolean pending = false, failed = auditError;
                for (File file : scoped) {
                    AuditSnapshot snapshot = auditSnapshots.get(file);
                    if (snapshot == null) { pending = true; continue; }
                    if (!checksCompromisedPasswords(snapshot.id)) { disabled.add(file); continue; }
                    pending |= auditContains(auditReport.optJSONArray("pending"), snapshot.id, null);
                    failed |= auditContains(auditReport.optJSONArray("failed"), snapshot.id, null);
                }
                if (disabled.size() == scoped.length) {
                    results.addView(secondary("Compromised password check not enabled"));
                } else {
                    for (File file : disabled) results.addView(secondary("Compromised password check not enabled for " + title(file) + " vault"));
                    if (pending) results.addView(secondary("Checking for compromised passwords…"));
                    if (failed) results.addView(secondary("Some passwords could not be checked. Sifra will retry."));
                }
            }
            JSONArray findings = auditReport.optJSONArray(keys[section]);
            if (section == 2 && findings != null) {
                for (int group = 0; group < findings.length(); group++) {
                    JSONArray groupFindings = findings.optJSONArray(group);
                    ArrayList<EntryRow> members = auditMembers(reuseItems, groupFindings);
                    if (scope != null && members.stream().noneMatch(item -> scope.equals(item.source))) continue;
                    if (members.stream().noneMatch(item -> matchesAuditSearch(item.entry, terms, fields))) continue;
                    LinearLayout card = section(results, "");
                    for (EntryRow member : members) {
                        String vaultName = scope != null && !scope.equals(member.source) ? title(member.source) : null;
                        renderEntryRow(card, member, 3, auditFields(member, groupFindings), vaultName, returnToAudit);
                    }
                }
            } else {
                for (EntryRow member : auditMembers(items, findings)) {
                    if (matchesAuditSearch(member.entry, terms, fields)) renderEntryRow(results, member, 3, auditFields(member, findings), null, returnToAudit);
                }
            }
            if (results.getChildCount() == before) {
                results.addView(secondary(auditLoading ? "Checking passwords…" : empty[section]));
            }
        }
        pinAuditHeaders(results, headers);
    }

    private LinearLayout auditHeader(int section) {
        String[] titles = {"Compromised passwords", "Weak passwords", "Reused passwords"};
        String[] descriptions = {
            "Passwords found in known data breaches. Sifra shares only a small part of each password’s hash and checks for a match on your device. You can enable this check in the vault’s security settings.",
            "Passwords with a low strength score based on their length and the variety of characters they use.",
            "Passwords saved in more than one field. Reusing a password across accounts is risky because one leak can put several accounts at risk."
        };
        int[] symbols = {android.R.drawable.ic_dialog_alert, android.R.drawable.ic_lock_lock, android.R.drawable.ic_menu_agenda};
        TextView heading = label(titles[section], 15);
        heading.setTypeface(headingFont);
        heading.setPadding(dp(12), dp(10), 0, dp(10));
        android.graphics.drawable.Drawable icon = tintedIcon(symbols[section]);
        icon.setBounds(0, 0, dp(18), dp(18));
        heading.setCompoundDrawablesRelative(icon, null, null, null);
        heading.setCompoundDrawablePadding(dp(8));
        heading.setAccessibilityHeading(true);
        LinearLayout header = new LinearLayout(this);
        header.setGravity(Gravity.CENTER_VERTICAL);
        header.setBackground(surface(backgroundColor));
        header.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        header.addView(iconButton(android.R.drawable.ic_menu_info_details, "About " + titles[section], view ->
            show(new AlertDialog.Builder(this).setTitle(titles[section]).setMessage(descriptions[section])
                .setPositiveButton("OK", null))), iconSize());
        return header;
    }

    private void pinAuditHeaders(LinearLayout results, ArrayList<LinearLayout> headers) {
        ScrollView scroll = activeScroll;
        FrameLayout pinned = (FrameLayout) canvas.findViewWithTag("audit-header");
        if (pinned == null) {
            pinned = new FrameLayout(this);
            pinned.setTag("audit-header");
            pinned.setVisibility(View.GONE);
            FrameLayout.LayoutParams placement = new FrameLayout.LayoutParams(-1, -2, Gravity.TOP);
            placement.setMargins(dp(16), 0, dp(16), 0);
            canvas.addView(pinned, placement);
        }
        FrameLayout slot = pinned;
        slot.removeAllViews();
        LinearLayout[] copies = {auditHeader(0), auditHeader(1), auditHeader(2)};
        int[] showing = {-1};
        Runnable update = () -> {
            int offset = results.getTop() - scroll.getScrollY();
            int section = -1;
            for (int i = 0; i < headers.size(); i++) {
                if (offset + headers.get(i).getTop() < 0) section = i;
            }
            if (section != showing[0]) {
                if (showing[0] >= 0) headers.get(showing[0]).setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_AUTO);
                slot.removeAllViews();
                showing[0] = section;
                slot.setVisibility(section < 0 ? View.GONE : View.VISIBLE);
                if (section >= 0) {
                    headers.get(section).setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO_HIDE_DESCENDANTS);
                    slot.addView(copies[section]);
                }
            }
            if (section >= 0) {
                int next = section + 1 == headers.size() ? 0
                    : Math.min(0, offset + headers.get(section + 1).getTop() - headers.get(section).getHeight());
                slot.setTranslationY(scroll.getTop() + next);
                slot.setClipBounds(new android.graphics.Rect(0, -next, scroll.getWidth(), headers.get(section).getHeight()));
            }
        };
        scroll.setOnScrollChangeListener((view, x, y, oldX, oldY) -> update.run());
        results.post(update);
    }

    private java.util.Set<String> auditFields(EntryRow item, JSONArray findings) {
        AuditSnapshot snapshot = auditSnapshots.get(item.source);
        if (snapshot == null || findings == null) return java.util.Collections.emptySet();
        for (int i = 0; i < findings.length(); i++) {
            JSONObject location = findings.optJSONObject(i);
            if (location == null || !snapshot.id.equals(location.optString("vault"))
                || !item.entry.optString("id").equals(location.optString("entry"))) continue;
            JSONArray fields = location.optJSONArray("fields");
            java.util.Set<String> ids = new java.util.HashSet<>();
            if (fields != null) {
                for (int j = 0; j < fields.length(); j++) ids.add(fields.optString(j));
            }
            return ids;
        }
        return java.util.Collections.emptySet();
    }

    private ArrayList<EntryRow> auditMembers(ArrayList<EntryRow> items, JSONArray findings) {
        ArrayList<EntryRow> members = new ArrayList<>();
        for (EntryRow item : items) {
            AuditSnapshot snapshot = auditSnapshots.get(item.source);
            if (snapshot != null && auditContains(findings, snapshot.id, item.entry.optString("id"))) members.add(item);
        }
        return members;
    }

    private boolean matchesAuditSearch(JSONObject entry, String[] terms, boolean fields) {
        String haystack = (fields ? searchText(entry) : entry.optString("title")).toLowerCase(Locale.ROOT);
        return Arrays.stream(terms).allMatch(haystack::contains);
    }

    private void entries(int filter) throws Exception {
        entries(filter, false);
    }

    private static final class EntryRow {
        final File source;
        final JSONObject entry;
        final String subtitle;
        EntryRow(File source, JSONObject entry) { this(source, entry, ""); }
        EntryRow(File source, JSONObject entry, String subtitle) {
            this.source = source;
            this.entry = entry;
            this.subtitle = subtitle;
        }
    }

    private void readEntries(ArrayList<EntryRow> items, File source, long handle) throws Exception {
        JSONObject data = (JSONObject) Core.run(handle, "entries");
        JSONArray array = data.getJSONArray("entries");
        JSONObject subtitles = data.getJSONObject("subtitles");
        for (int i = 0; i < array.length(); i++) {
            JSONObject entry = array.getJSONObject(i);
            items.add(new EntryRow(source, entry, subtitles.optString(entry.getString("id"))));
        }
    }

    private ArrayList<EntryRow> readVaultEntries(boolean all) throws Exception {
        ArrayList<EntryRow> items = new ArrayList<>();
        readEntries(items, vault, session);
        if (all) {
            for (File source : localVaults()) {
                if (source.equals(vault)) continue;
                long handle = Core.unlock(source.getPath(), multiKey);
                try { readEntries(items, source, handle); }
                finally { Core.close(handle); }
            }
        }
        return items;
    }

    private void entries(int filter, boolean all) throws Exception {
        ArrayList<EntryRow> items = readVaultEntries(all);
        page("Sifra", all ? () -> entries(filter) : null);
        swipeTab = filter;
        swipeAll = all;
        noteActivity();
        int toolbarStart = toolbar.getChildCount();
        java.util.Set<EntryRow> selected = new java.util.LinkedHashSet<>();
        TextView headerTitle = (TextView) toolbar.getChildAt(toolbarStart - 1);
        headerTitle.setTooltipText(all ? "All vaults" : title(vault));
        Action navigationBack = back;
        String iconName = appearance == FlowView.Theme.PAPER ? "sifra_icon_paper"
            : appearance == FlowView.Theme.AMBER ? "sifra_icon_amber" : "sifra_icon";
        android.graphics.drawable.Drawable brand = getDrawable(iconResource(iconName));
        if (brand != null) {
            brand.setBounds(0, 0, dp(36), dp(36));
            headerTitle.setCompoundDrawablesRelative(brand, null, null, null);
            headerTitle.setCompoundDrawablePadding(dp(8));
        }
        Runnable[] rerender = {null};
        Runnable renderToolbar = () -> {
            toolbar.removeViews(toolbarStart, toolbar.getChildCount() - toolbarStart);
            headerTitle.setText(selected.isEmpty() ? "Sifra" : selected.size() + " selected");
            if (selected.isEmpty()) {
                back = navigationBack;
                toolbarIcon(iconResource("nav_vault"), "Choose vault", () -> chooseVault(filter, all));
                toolbarIcon(iconResource("nav_lock"), "Lock vault", this::lock);
                toolbarMenu(iconResource("nav_settings"), "Settings",
                    new String[]{changedVaultKeys.contains(vault) ? null : "Sync now", "Trash", "Vault settings", "App settings"},
                    () -> syncCloud(true), () -> trash(filter, all), () -> vaultSettings(filter), () -> settings(filter));
            } else {
                back = () -> {
                    selected.clear();
                    rerender[0].run();
                };
                toolbarIcon(android.R.drawable.ic_menu_close_clear_cancel, "Cancel selection", () -> back.run());
                toolbarIcon(android.R.drawable.ic_menu_set_as, "Move selected entries", () ->
                    chooseBatchDestination(new ArrayList<>(selected), filter, all));
                toolbarIcon(android.R.drawable.ic_menu_delete, "Move selection to Trash", () ->
                    confirm("Move selected entries to Trash?", "Move to Trash", () ->
                        changeSelectedEntries(new ArrayList<>(selected), null, filter, all)));
            }
        };
        if (filter != 3) floatingAdd(() -> {
            new CloudStore(this, vault).requireWritable();
            JSONObject blank = (JSONObject) core("blank", "", "");
            JSONArray fields = blank.getJSONArray("sections").getJSONObject(0).getJSONArray("fields");
            while (fields.length() > 2) fields.remove(fields.length() - 1);
            if (filter == 2) blank.getJSONArray("sections").getJSONObject(0)
                .put("fields", new JSONArray().put(newField("OneTimeCode", "One-time code")));
            edit(blank, filter, false);
        });
        LinearLayout tabs = new LinearLayout(this);
        tabs.setPadding(dp(8), 0, dp(8), 0);
        screen.addView(tabs, screen.indexOfChild(activeScroll));
        String[] names = {"Favorites", "All items", "One-time codes", "Password Audit"};
        for (int i = 0; i < names.length; i++) {
            int tab = i;
            LinearLayout item = column();
            item.setFocusableInTouchMode(false);
            tabs.addView(item, new LinearLayout.LayoutParams(0, -2, 1));
            Button tabButton = actionButton(item, names[i], () -> entries(tab, all), false);
            tabButton.setGravity(Gravity.CENTER);
            tabButton.setTypeface(interfaceFont);
            tabButton.setTextSize(13);
            tabButton.setPadding(dp(4), 0, dp(4), 0);
            tabButton.setTextColor(i == filter ? accentColor : textColor);
            tabButton.setSelected(i == filter);
            View indicator = new View(this);
            indicator.setBackgroundColor(i == filter ? accentColor : 0x337f9286);
            item.addView(indicator, new LinearLayout.LayoutParams(-1, dp(2)));
        }
        LinearLayout searchBar = new LinearLayout(this);
        searchBar.setGravity(Gravity.CENTER_VERTICAL);
        searchBar.setPadding(dp(16), dp(6), dp(8), dp(4));
        screen.addView(searchBar, screen.indexOfChild(activeScroll));
        LinearLayout searchBox = new LinearLayout(this);
        searchBox.setGravity(Gravity.CENTER_VERTICAL);
        searchBox.setPadding(dp(10), 0, dp(2), 0);
        searchBar.addView(searchBox, new LinearLayout.LayoutParams(0, -2, 1));
        entrySearchBox = searchBox;
        ImageView searchIcon = new ImageView(this);
        searchIcon.setImageResource(iconResource("nav_search"));
        searchIcon.setImageTintList(ColorStateList.valueOf(appearance.dim));
        searchIcon.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        searchBox.addView(searchIcon, new LinearLayout.LayoutParams(dp(20), dp(20)));
        EditText search = input(searchBox, "", "", false);
        entrySearch = search;
        search.setSingleLine(true);
        search.setTextSize(16);
        search.setBackground(null);
        search.setPadding(dp(8), 0, 0, 0);
        search.setLayoutParams(new LinearLayout.LayoutParams(0, dp(48), 1));
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH
            | android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        Runnable styleSearchBox = () -> {
            GradientDrawable fill = surface(surfaceColor);
            int border = search.hasFocus() ? accentColor : appearance.dim & 0x00ffffff | 0x44000000;
            fill.setStroke(dp(1), border);
            searchBox.setBackground(fill);
        };
        search.setOnFocusChangeListener((view, focused) -> styleSearchBox.run());
        styleSearchBox.run();
        search.setOnEditorActionListener((view, action, event) -> {
            if (action != android.view.inputmethod.EditorInfo.IME_ACTION_SEARCH) return false;
            dismissEntrySearch();
            return true;
        });
        ImageButton clearSearch = iconButton(android.R.drawable.ic_menu_close_clear_cancel,
            "Clear search", view -> search.setText(""));
        clearSearch.setImageTintList(ColorStateList.valueOf(appearance.dim));
        clearSearch.setVisibility(View.GONE);
        searchBox.addView(clearSearch, iconSize());
        ImageButton searchScope = iconButton(iconResource("nav_search_fields"), "Search all fields", view -> {
            searchAllFields = !searchAllFields;
            rerender[0].run();
        });
        searchBox.addView(searchScope, iconSize());
        boolean[] sortByName = {getPreferences(MODE_PRIVATE).getBoolean("sortEntriesByName", false)};
        ImageButton sort = new ImageButton(this);
        sort.setBackground(touchBackground(0, 24));
        Runnable updateSortButton = () -> {
            sort.setImageDrawable(tintedIcon(sortByName[0]
                ? android.R.drawable.ic_menu_sort_alphabetically : android.R.drawable.ic_menu_recent_history));
            String action = sortByName[0] ? "Sort by last modified" : "Sort by name";
            sort.setContentDescription((sortByName[0] ? "Alphabetical order. " : "Last modified. ") + action);
            sort.setTooltipText(action);
        };
        updateSortButton.run();
        sort.setOnClickListener(view -> {
            sortByName[0] = !sortByName[0];
            updateSortButton.run();
            getPreferences(MODE_PRIVATE).edit().putBoolean("sortEntriesByName", sortByName[0]).apply();
            rerender[0].run();
        });
        searchBar.addView(sort, iconSize());
        body.setPadding(dp(16), dp(4), dp(16), dp(88));
        LinearLayout results = column();
        body.addView(results);
        String[] selectedTag = {null};
        if (filter == 1) {
            java.util.Map<String, Integer> tags = new java.util.TreeMap<>(String.CASE_INSENSITIVE_ORDER);
            for (EntryRow item : items) for (String tag : entryTags(item.entry)) tags.merge(tag, 1, Integer::sum);
            if (!tags.isEmpty()) {
                android.widget.HorizontalScrollView tagScroll = new android.widget.HorizontalScrollView(this);
                tagScroll.setHorizontalScrollBarEnabled(false);
                LinearLayout chips = new LinearLayout(this);
                tagScroll.addView(chips);
                screen.addView(tagScroll, screen.indexOfChild(activeScroll));
                for (java.util.Map.Entry<String, Integer> tag : tags.entrySet()) {
                    Button chip = actionButton(chips, "#" + tag.getKey() + "  " + tag.getValue(), () -> {
                        selectedTag[0] = tag.getKey().equals(selectedTag[0]) ? null : tag.getKey();
                        for (int i = 0; i < chips.getChildCount(); i++) {
                            View child = chips.getChildAt(i);
                            boolean active = selectedTag[0] != null && selectedTag[0].equals(child.getTag());
                            child.setSelected(active);
                            child.setBackground(touchBackground(active ? surfaceColor : 0, 20));
                        }
                        rerender[0].run();
                    }, false);
                    chip.setTag(tag.getKey());
                    chip.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
                }
            }
        }
        Runnable render = () -> {
            search.setHint(searchAllFields ? "Search all fields" : "Search by name");
            searchScope.setSelected(searchAllFields);
            String nextScope = searchAllFields ? "Search by name" : "Search all fields";
            searchScope.setContentDescription(nextScope);
            searchScope.setTooltipText(nextScope);
            searchScope.setImageTintList(ColorStateList.valueOf(searchAllFields ? accentColor : appearance.dim));
            searchScope.setBackground(touchBackground(searchAllFields ? accentColor & 0x00ffffff | 0x22000000 : 0, 8));
            clearSearch.setVisibility(search.length() == 0 ? View.GONE : View.VISIBLE);
            renderToolbar.run();
            ticks.removeCallbacksAndMessages(null);
            results.removeAllViews();
            String[] terms = search.getText().toString().trim().toLowerCase(Locale.ROOT).split("\\s+");
            Comparator<EntryRow> order = sortByName[0]
                ? Comparator.comparing(row -> row.entry.optString("title"), String.CASE_INSENSITIVE_ORDER)
                : Comparator.comparingLong((EntryRow row) -> row.entry.optLong("updated_at")).reversed();
            ArrayList<EntryRow> ordered = new ArrayList<>(items);
            ordered.sort(order);
            if (filter == 3) {
                renderPasswordAudit(results, ordered, all, terms, searchAllFields, order);
                return;
            }
            for (EntryRow item : ordered) {
                JSONObject entry = item.entry;
                String name = entry.optString("title");
                String text = searchAllFields ? searchText(entry) : name;
                String haystack = text.toLowerCase(Locale.ROOT);
                if (!Arrays.stream(terms).allMatch(haystack::contains)) continue;
                if (filter == 0 && !entry.optBoolean("favorite")) continue;
                if (filter == 2 && !hasCode(entry)) continue;
                if (selectedTag[0] != null && entryTags(entry).stream().noneMatch(selectedTag[0]::equalsIgnoreCase)) continue;
                LinearLayout entryCard = renderEntryRow(results, item, filter, java.util.Collections.emptySet(),
                    all ? title(item.source) : null, () -> entries(filter, all));
                if (filter != 2) {
                    LinearLayout entryButton = (LinearLayout) entryCard.getChildAt(0);
                    Runnable toggle = () -> {
                        dismissEntrySearch();
                        if (!selected.add(item)) selected.remove(item);
                        rerender[0].run();
                    };
                    entryButton.setOnLongClickListener(view -> { toggle.run(); return true; });
                    if (!selected.isEmpty()) {
                        boolean checked = selected.contains(item);
                        CheckBox indicator = new CheckBox(this);
                        indicator.setButtonTintList(ColorStateList.valueOf(checked ? accentColor : appearance.dim));
                        indicator.setChecked(checked);
                        indicator.setClickable(false);
                        indicator.setFocusable(false);
                        indicator.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
                        entryButton.addView(indicator, 0, iconSize());
                        entryButton.setOnClickListener(view -> toggle.run());
                        entryButton.setSelected(checked);
                        if (checked) entryButton.setBackground(touchBackground(accentColor & 0x00ffffff | 0x33000000, 10));
                        entryButton.getChildAt(entryButton.getChildCount() - 1).setVisibility(View.GONE);
                    }
                }
                if (filter == 2) {
                    JSONArray sections = entry.optJSONArray("sections");
                    for (int i = 0; i < sections.length(); i++) {
                        JSONArray fields = sections.optJSONObject(i).optJSONArray("fields");
                        for (int j = 0; j < fields.length(); j++) {
                            JSONObject field = fields.optJSONObject(j);
                            if (field.optString("kind").equals("OneTimeCode")) {
                                code(entryCard, field.optString("value"));
                            }
                        }
                    }
                }
                View divider = new View(this);
                divider.setBackgroundColor(appearance.dim & 0x00ffffff | 0x33000000);
                LinearLayout.LayoutParams separator = new LinearLayout.LayoutParams(-1, dp(1));
                separator.setMarginStart(dp(54));
                results.addView(divider, separator);
            }
            if (results.getChildCount() == 0) results.addView(label("No entries", 16));
        };
        rerender[0] = render;
        refreshVisibleEntries = () -> {
            if (!selected.isEmpty()) return;
            ArrayList<EntryRow> updated = readVaultEntries(all);
            items.clear();
            items.addAll(updated);
            render.run();
        };
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            public void onTextChanged(CharSequence s, int start, int before, int count) { render.run(); }
            public void afterTextChanged(Editable s) {}
        });
        renderAudit = filter == 3 ? render : null;
        refreshPasswordAudit();
        render.run();
    }

    private static java.util.Set<String> entryTags(JSONObject entry) {
        java.util.Set<String> tags = new java.util.TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        JSONArray values = entry.optJSONArray("tags");
        if (values != null) for (int i = 0; i < values.length(); i++) tags.add(values.optString(i));
        tags.remove("");
        return tags;
    }

    private void chooseBatchDestination(ArrayList<EntryRow> selection, int filter, boolean all) {
        page("Move to vault", () -> entries(filter, all));
        File[] targets = localVaults();
        Arrays.sort(targets, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
        for (File target : targets) {
            actionButton(body, title(target), () -> changeSelectedEntries(selection, target, filter, all), false)
                .setEnabled(selection.stream().anyMatch(row -> !target.equals(row.source)));
        }
    }

    private void changeSelectedEntries(ArrayList<EntryRow> selection, File target, int filter, boolean all) throws Exception {
        java.util.Map<File, JSONArray> groups = new java.util.LinkedHashMap<>();
        for (EntryRow row : selection) if (!row.source.equals(target)) {
            groups.computeIfAbsent(row.source, source -> new JSONArray()).put(row.entry.getString("id"));
        }
        if (target == null && groups.size() == 1 && groups.containsKey(vault)) {
            core("deleteEntries", groups.get(vault).toString(), "");
            entries(filter, all);
            return;
        }
        authorizeVaultChoice(() -> {
            if (target != null) new CloudStore(this, target).requireWritable();
            for (File source : groups.keySet()) new CloudStore(this, source).requireWritable();
            byte[] key = multiKey.clone();
            java.util.Set<File> affected = new java.util.LinkedHashSet<>(groups.keySet());
            if (target != null) affected.add(target);
            Action done = () -> { syncChangedVaults(affected); entries(filter, all); };
            background(target == null ? "Moving to Trash" : "Moving entries", () -> {
                long destination = 0;
                try {
                    if (target != null) destination = Core.unlock(target.getPath(), key);
                    for (java.util.Map.Entry<File, JSONArray> group : groups.entrySet()) {
                        long source = Core.unlock(group.getKey().getPath(), key);
                        try {
                            if (destination == 0) Core.run(source, "deleteEntries", group.getValue().toString());
                            else Core.moveEntries(source, destination, group.getValue());
                        } finally { Core.close(source); }
                    }
                } finally { Core.close(destination); Arrays.fill(key, (byte) 0); }
            }, done, done, () -> !isDestroyed() && foreground && session != 0);
        });
    }

    private LinearLayout renderEntryRow(LinearLayout results, EntryRow item, int filter,
        java.util.Set<String> auditedFields, String vaultName, Action returnToList) {
        JSONObject entry = item.entry;
        LinearLayout rowGroup = column();
        rowGroup.setFocusableInTouchMode(false);
        results.addView(rowGroup, new LinearLayout.LayoutParams(-1, -2));

        LinearLayout action = new LinearLayout(this);
        action.setGravity(Gravity.CENTER_VERTICAL);
        action.setPadding(0, dp(10), 0, dp(10));
        action.setMinimumHeight(dp(62));
        action.setBackground(touchBackground(0, 10));
        action.setScreenReaderFocusable(true);
        action.setFocusable(true);
        action.setOnClickListener(view -> attempt(() -> {
            if (!item.source.equals(vault)) switchVault(item.source);
            detail(entry, filter, auditedFields, returnToList);
        }));
        rowGroup.addView(action, new LinearLayout.LayoutParams(-1, -2));

        action.addView(entryIconView(entry, 42), new LinearLayout.LayoutParams(dp(42), dp(42)));
        LinearLayout captions = column();
        captions.setFocusableInTouchMode(false);
        LinearLayout.LayoutParams captionsLayout = new LinearLayout.LayoutParams(0, -2, 1);
        captionsLayout.setMarginStart(dp(12));
        action.addView(captions, captionsLayout);
        TextView title = rowCaption(entry.optString("title"), 16, textColor);
        title.setTypeface(headingFont);
        captions.addView(title);
        if (vaultName == null || !item.subtitle.isEmpty()) {
            captions.addView(rowCaption(item.subtitle, 13, appearance.dim));
        }
        if (vaultName != null) captions.addView(rowCaption(vaultName, 12, appearance.dim));

        if (entry.optBoolean("favorite")) {
            TextView star = rowCaption("★", 14, accentColor);
            star.setContentDescription("Favorite");
            star.setGravity(Gravity.CENTER);
            action.addView(star, new LinearLayout.LayoutParams(dp(20), -2));
        }
        TextView arrow = rowCaption("›", 22, appearance.dim);
        arrow.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        arrow.setGravity(Gravity.END | Gravity.CENTER_VERTICAL);
        action.addView(arrow, new LinearLayout.LayoutParams(dp(18), -2));
        return rowGroup;
    }

    private TextView rowCaption(String text, int size, int color) {
        TextView caption = new TextView(this);
        caption.setText(text);
        caption.setTextSize(size);
        caption.setTextColor(color);
        caption.setTypeface(interfaceFont);
        caption.setSingleLine(true);
        caption.setEllipsize(TextUtils.TruncateAt.END);
        return caption;
    }

    private static final int[] AVATAR_COLORS = {
        0xff6070d6, 0xff3e9e8c, 0xffbe7060, 0xff8c6abe,
        0xff5684b4, 0xffba8a50, 0xff78945e, 0xffac5e80,
    };

    private View entryIconView(JSONObject entry, int size) {
        android.graphics.drawable.Drawable websiteIcon = cachedWebsiteIcon(entry);
        if (websiteIcon != null) {
            ImageView image = new ImageView(this);
            image.setImageDrawable(websiteIcon);
            image.setScaleType(ImageView.ScaleType.FIT_CENTER);
            int inset = dp(Math.round(size * .14f));
            image.setPadding(inset, inset, inset, inset);
            GradientDrawable tile = surface(0xffffffff);
            tile.setCornerRadius(dp(Math.round(size * .22f)));
            image.setBackground(tile);
            image.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
            return image;
        }
        StringBuilder initials = new StringBuilder();
        for (String word : entry.optString("title").trim().split("\\s+")) {
            if (!word.isEmpty()) initials.appendCodePoint(word.codePointAt(0));
            if (initials.codePointCount(0, initials.length()) >= 2) break;
        }
        int hash = 5381;
        for (byte value : entry.optString("id").getBytes(java.nio.charset.StandardCharsets.UTF_8)) {
            hash = hash * 33 + (value & 0xff);
        }
        int color = AVATAR_COLORS[Math.floorMod(hash, AVATAR_COLORS.length)];
        GradientDrawable tile = new GradientDrawable(GradientDrawable.Orientation.TOP_BOTTOM,
            new int[]{color, color & 0x00ffffff | 0xb8000000});
        tile.setCornerRadius(dp(Math.round(size * .27f)));
        TextView avatar = rowCaption(initials.length() == 0 ? "?" : initials.toString().toUpperCase(Locale.ROOT),
            Math.round(size * .36f), 0xffffffff);
        avatar.setTypeface(headingFont);
        avatar.setGravity(Gravity.CENTER);
        avatar.setBackground(tile);
        avatar.setImportantForAccessibility(View.IMPORTANT_FOR_ACCESSIBILITY_NO);
        return avatar;
    }

    private android.graphics.drawable.Drawable cachedWebsiteIcon(JSONObject entry) {
        if (iconsEnabled()) {
            String site = website(entry);
            if (!site.isEmpty()) {
                try {
                    Object location = Core.run(0, "faviconPath", site, iconDirectory());
                    if (location instanceof String) {
                        return android.graphics.drawable.Drawable.createFromPath((String) location);
                    }
                } catch (Exception ignored) {}
            }
        }
        return null;
    }

    private void switchVault(File target) throws Exception {
        long opened = Core.unlock(target.getPath(), multiKey);
        Core.close(session);
        session = opened;
        vault = target;
        scheduleSync();
    }

    private void chooseVault(int filter, boolean all) {
        page("Vaults", () -> entries(filter, all));
        File[] files = localVaults();
        Arrays.sort(files, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
        for (File file : files) {
            button(vaultChoiceLabel(file), () -> {
                if (file.equals(vault)) entries(filter);
                else authorizeVaultChoice(() -> { switchVault(file); entries(filter); });
            });
        }
        button("All vaults", () -> authorizeVaultChoice(() -> entries(filter, true)));
    }

    private String vaultChoiceLabel(File file) {
        return title(file) + (changedVaultKeys.contains(file) ? " · Remote key changed" : "");
    }

    private void authorizeVaultChoice(Action action) throws Exception {
        if (multiKey != null) { action.run(); return; }
        if (deviceMode()) {
            useDevice(key -> {
                multiKey = key.clone();
                action.run();
            });
            return;
        }
        page("Unlock vaults", this::lock);
        EditText password = input("Master password", "", true);
        primary("Unlock", () -> {
            String secret = password.getText().toString();
            byte[][] result = {null};
            background("Unlocking vaults", () -> result[0] = android.util.Base64.decode(
                (String) Core.run(0, "archiveKey", secret), android.util.Base64.DEFAULT),
                () -> { multiKey = result[0]; action.run(); }, () -> chooseVault(1, false), () -> {
                    boolean active = !isDestroyed() && foreground && session != 0;
                    if (!active && result[0] != null) Arrays.fill(result[0], (byte) 0);
                    return active;
                });
        });
    }

    private void resumeVault(File selected, Action continuation) throws Exception {
        if (session != 0 && selected.equals(vault)) { continuation.run(); return; }
        Action retry = () -> resumeVault(selected, continuation);
        page("Unlock " + title(selected), this::lock);
        if (deviceMode()) {
            primary("Unlock", () -> useDevice(key -> resumeVaultWithKey(selected, key.clone(), null, continuation, retry)));
            return;
        }
        EditText password = input("Master password", "", true);
        primary("Unlock", () -> {
            String secret = password.getText().toString();
            password.setText("");
            resumeVaultWithKey(selected, null, secret, continuation, retry);
        });
        if (BiometricUnlock.enabled(this)) {
            button("Use biometrics", () -> biometricPrompt = BiometricUnlock.unlock(this,
                key -> resumeVaultWithKey(selected, key.clone(), null, continuation, retry),
                message -> showError(new IOException(message))));
        }
    }

    private void resumeVaultWithKey(File selected, byte[] deviceKey, String password, Action continuation, Action retry) {
        byte[][] key = {deviceKey};
        long[] opened = {0};
        interruptedUnlock = false;
        background("Unlocking vault", () -> {
            if (key[0] == null) {
                key[0] = android.util.Base64.decode((String) Core.run(0, "archiveKey", password), android.util.Base64.DEFAULT);
            }
            opened[0] = Core.unlock(selected.getPath(), key[0]);
        }, () -> {
            session = opened[0];
            multiKey = key[0];
            vault = selected;
            noteActivity();
            scheduleSync();
            continuation.run();
        }, retry, () -> {
            boolean active = !isDestroyed() && foreground && !interruptedUnlock;
            if (!active || opened[0] == 0) {
                Core.close(opened[0]);
                if (key[0] != null) Arrays.fill(key[0], (byte) 0);
            }
            return active;
        });
    }

    private void vaultSettings(int filter) {
        settingsPage(SettingsTab.VAULT, filter);
        vaultSettingsScreen = screen;
        LinearLayout settings = body;
        File selected = vault;
        CloudStore connection = new CloudStore(this, selected);
        if (!connection.connected()) changedVaultKeys.remove(selected);
        boolean keyChanged = changedVaultKeys.contains(selected);
        body = section(settings, "Vaults");
        button(vaultChoiceLabel(selected), () -> {
            File[] files = localVaults();
            Arrays.sort(files, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
            String[] labels = Arrays.stream(files).map(this::vaultChoiceLabel).toArray(String[]::new);
            show(new AlertDialog.Builder(this).setTitle("Choose vault")
                .setSingleChoiceItems(labels, Arrays.asList(files).indexOf(selected), (dialog, index) -> {
                    dialog.dismiss();
                    attempt(() -> {
                        if (!files[index].equals(vault)) switchVault(files[index]);
                        vaultSettings(filter);
                    });
                }).setNegativeButton("Cancel", null));
        });
        button("Create vault", () -> { lock(); credentials(null, null, false); });
        button("Open vault", () -> openVaultSources(() -> vaultSettings(filter)));
        button("Import from another password manager", () -> importFormats(() -> vaultSettings(filter)));
        body = section(settings, "Vault security");
        try {
            String id = (String) Core.run(0, "vaultInfo", selected.getPath());
            android.widget.Switch check = new android.widget.Switch(this);
            check.setText("Check compromised passwords");
            check.setChecked(checksCompromisedPasswords(id));
            check.setOnCheckedChangeListener((view, allowed) -> {
                if (allowed) auditRescans.add(id);
                else auditRescans.remove(id);
                getSharedPreferences("passwordAudit", MODE_PRIVATE).edit().putBoolean(id, allowed).apply();
                updateAuditReport();
                if (allowed && auditRescans.contains(id)) refreshPasswordAudit();
            });
            check.setMinHeight(dp(48));
            body.addView(check);
            body.addView(secondary("Check whether any password appeared in a data leak. Only a short part of its hash is sent."));
        } catch (Exception ignored) {}
        android.content.SharedPreferences autofill = getSharedPreferences("autofill", MODE_PRIVATE);
        android.widget.Switch fill = new android.widget.Switch(this);
        fill.setText("Use in Password AutoFill");
        fill.setChecked(autofill.getBoolean(selected.getName(), false));
        fill.setOnCheckedChangeListener((view, allowed) -> autofill.edit().putBoolean(selected.getName(), allowed).apply());
        fill.setMinHeight(dp(48));
        body.addView(fill);
        if (keyChanged) navigationRow("Recover changed key", android.R.drawable.ic_dialog_alert,
            () -> recoverCloudKey(selected, filter, ""));
        button("Share vault access", () -> startActivityForResult(
            new Intent(this, PairingActivity.class).putExtra("file", vault.getName()), PAIR));
        button("Test Recovery Words", () -> testWords(selected, "", filter));
        try {
            JSONObject protection = (JSONObject) Core.run(session, "vaultProtection");
            button("Rotate vault key",
                () -> changeVaultProtection(selected, filter, protection.getBoolean("recovery"), "", null));
        } catch (Exception ignored) {}
        body = section(settings, "Storage & sync");
        if (!keyChanged) button("Manage cloud connection", () -> startActivityForResult(
            new Intent(this, CloudActivity.class).putExtra("file", vault.getName()), CLOUD));
        if (connection.connected()) {
            boolean writable = false;
            try {
                JSONObject state = connection.read();
                JSONObject config = state.getJSONObject("config");
                String provider = "s3".equals(config.optString("provider")) ? "S3-compatible storage" : "Dropbox";
                body.addView(secondary(provider + " · " + config.optString("remote_name", title(selected))));
                long lastSync = state.optLong("lastSync");
                body.addView(secondary("Last sync: " + (lastSync > 0
                    ? java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(lastSync)) : "Never")));
                writable = !config.optBoolean("read_only");
                if (!writable) body.addView(secondary("Read-only access"));
            } catch (Exception error) { body.addView(secondary("Cloud settings are unavailable")); }
            actionButton(body, "Sync now", () -> syncCloud(true), false).setEnabled(!keyChanged);
            if (keyChanged) {
                Button overwrite = actionButton(body, "Remote key changed! Overwrite with current key",
                    () -> reviewCloudCopies(selected, filter, true), false);
                overwrite.setTextColor(0xffe26b70);
                overwrite.setEnabled(writable);
                button("Disconnect", () -> confirm("Disconnect cloud storage? Both copies of the vault are kept.", "Disconnect", () ->
                    background("Disconnecting", () -> CloudStore.disconnect(connection), () -> {
                        changedVaultKeys.remove(selected);
                        vaultSettings(filter);
                    }, () -> vaultSettings(filter), () -> foreground && selected.equals(vault) && !isDestroyed())));
            } else {
                button("Review cloud copies", () -> reviewCloudCopies(selected, filter));
            }
        } else body.addView(secondary("Device only"));
        body = section(settings, "Vault management");
        button("Rename vault", () -> {
            page("Rename vault", () -> vaultSettings(filter));
            EditText name = input("Vault name", title(vault), false);
            primary("Save", () -> {
                File target = vaultFile(name.getText().toString());
                if (target.equals(vault)) { vaultSettings(filter); return; }
                if (target.exists()) throw new IOException("A vault already uses that name.");
                if (!vault.renameTo(target)) throw new IOException("Could not rename the vault.");
                try {
                    new CloudStore(this, vault).rename(new CloudStore(this, target));
                } catch (Exception error) {
                    if (!target.renameTo(vault)) lock();
                    throw error;
                }
                if (autofill.getBoolean(vault.getName(), false)) {
                    autofill.edit().remove(vault.getName()).putBoolean(target.getName(), true).apply();
                }
                if (changedVaultKeys.remove(vault)) changedVaultKeys.add(target);
                lock();
            });
        });
        button("Export encrypted vault", () -> {
            exportSource = vault;
            chooseDocument(EXPORT_VAULT);
        });
        button("Export unencrypted JSON", () -> show(new AlertDialog.Builder(this)
            .setTitle("Export unencrypted JSON?")
            .setMessage("Anyone who can open the exported file can read its passwords.")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Choose destination", (d, which) -> {
                exportSource = vault;
                chooseDocument(EXPORT_JSON);
            })));
        body = section(settings, "Danger zone");
        button("Delete vault", () -> deleteVaultForm(selected, filter));
        button("Unlink vault", () -> confirm("Unlink vault?", "Unlink", () -> unlinkVault(selected)));
    }

    private void reviewCloudCopies(File selected, int filter) {
        reviewCloudCopies(selected, filter, false);
    }

    private void reviewCloudCopies(File selected, int filter, boolean overwriteRotated) {
        if (syncing || session == 0 || !selected.equals(vault)) {
            showError(new IOException("Unlock the vault and wait for sync to finish."));
            return;
        }
        CloudStore store = new CloudStore(this, selected);
        long active = Core.cloneSession(session);
        if (active == 0) return;
        JSONObject[] result = {null};
        background("Checking cloud and local copies", () -> {
            try { result[0] = CloudStore.reviewCopies(store, active, overwriteRotated); }
            finally { Core.close(active); }
        }, () -> {
            JSONObject copies = result[0];
            if (overwriteRotated) {
                vaultSettings(filter);
                if (!copies.getBoolean("canUpload")) throw new IOException("This cloud connection does not allow a safe overwrite.");
                show(new AlertDialog.Builder(this).setTitle("Overwrite the cloud vault?")
                    .setMessage("This uploads the vault with this device’s key and reverses the key rotation. Changes found only in the cloud copy will be overwritten. Sifra keeps the previous cloud copy on this device.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Overwrite", (dialog, index) -> attempt(() -> chooseCloudCopy(selected, filter, copies, false))));
                return;
            }
            page("Review cloud copies", () -> vaultSettings(filter));
            body.addView(label("Vault: " + title(selected), 18));
            if (copies.getBoolean("same")) {
                body.addView(secondary("The copies contain the same vault data."));
                return;
            }
            body.addView(secondary("This device: " + copies.getInt("localCount") + " entries\nCloud: " + copies.getInt("remoteCount") + " entries"));
            body.addView(secondary("The other copy will be saved under Saved cloud conflict copies in App settings."));
            button("Use cloud copy", () -> confirm("Replace the copy on this device?", "Use cloud copy", () ->
                chooseCloudCopy(selected, filter, copies, true)));
            if (!copies.getBoolean("readOnly")) button("Keep this device and upload", () ->
                confirm("Replace the cloud copy?", "Upload local copy", () -> chooseCloudCopy(selected, filter, copies, false)));
        }, () -> vaultSettings(filter), () -> !isDestroyed() && foreground && selected.equals(vault));
    }

    private void chooseCloudCopy(File selected, int filter, JSONObject choice, boolean useRemote) throws Exception {
        if (syncing || session == 0 || !selected.equals(vault)) throw new IOException("Unlock the vault and wait for sync to finish.");
        File copies = cloudCopiesDirectory();
        Files.createDirectories(copies.toPath());
        File saved = new File(copies, title(selected) + " " + (useRemote ? "local" : "cloud")
            + " " + UUID.randomUUID().toString().substring(0, 8) + ".vault");
        long active = Core.cloneSession(session);
        if (active == 0) throw new IOException("Could not open this vault.");
        background("Saving cloud choice", () -> {
            try { CloudStore.chooseCopy(new CloudStore(this, selected), active, choice, useRemote, saved); }
            finally { Core.close(active); }
        }, () -> {
            if (choice.optBoolean("overwriteRotated")) changedVaultKeys.remove(selected);
            vaultSettings(filter);
        }, () -> vaultSettings(filter), () -> !isDestroyed() && foreground && selected.equals(vault));
    }

    private File cloudCopiesDirectory() { return new File(getNoBackupFilesDir(), "cloud-conflict-copies"); }

    private void unlinkVault(File selected) {
        lock();
        background("Unlinking vault", () -> {
            synchronized (CloudStore.class) {
                File unlinked = new File(directory, "unlinked");
                Files.createDirectories(unlinked.toPath());
                Files.move(selected.toPath(), new File(unlinked, selected.getName()).toPath());
                new CloudStore(this, selected).disconnect();
                getSharedPreferences("autofill", MODE_PRIVATE).edit().remove(selected.getName()).apply();
            }
        }, this::home, this::home);
    }

    private void recoverCloudKey(File selected, int filter, String preset) {
        page("Vault key changed", () -> vaultSettings(filter));
        EditText words = input("Recovery Words", preset, true);
        button("Load Recovery Words QR", () -> loadWords(scanned -> attempt(() -> resumeVault(selected,
            () -> recoverCloudKey(selected, filter, scanned.isEmpty() ? preset : scanned)))));
        primary("Recover vault", () -> authorizeVaultChoice(() -> {
            if (session == 0 || !selected.equals(vault) || syncing) throw new IOException("Wait for the vault to finish syncing.");
            String phrase = words.getText().toString().trim().replaceAll("\\s+", " ");
            byte[] key = multiKey.clone();
            CloudStore connection = new CloudStore(this, selected);
            long active = Core.cloneSession(session);
            if (active == 0) { Arrays.fill(key, (byte) 0); throw new IOException("Unlock the vault first."); }
            background("Recovering vault", () -> {
                try { CloudStore.recover(connection, active, 0, selected, key, phrase, null); }
                finally { Arrays.fill(key, (byte) 0); }
            }, () -> {
                Core.close(session);
                session = active;
                changedVaultKeys.remove(selected);
                scheduleSync();
                vaultSettings(filter);
            }, () -> { Core.close(active); recoverCloudKey(selected, filter, phrase); }, () -> {
                boolean valid = !isDestroyed() && foreground && session != 0 && selected.equals(vault);
                if (!valid) Core.close(active);
                return valid;
            });
        }));
        button("Pair another device", () -> {
            if (session == 0 || !selected.equals(vault) || syncing) throw new IOException("Wait for the vault to finish syncing.");
            CloudStore connection = new CloudStore(this, selected);
            File remote = new File(getCacheDir(), "cloud-pair-" + java.util.UUID.randomUUID());
            JSONObject request = connection.read().put("destination", remote.getPath());
            long active = Core.cloneSession(session);
            if (active == 0) throw new IOException("Unlock the vault first.");
            background("Downloading vault", () -> {
                try { Core.cloud(active, "downloadRotated", request, null); }
                finally { Core.close(active); }
            }, () -> startActivityForResult(new Intent(this, PairingActivity.class).putExtra("file", selected.getName())
                .putExtra("cloudFile", remote.getName()).putExtra("recoverRotated", true), PAIR_ROTATED),
                () -> remote.delete(), () -> {
                    boolean valid = !isDestroyed() && foreground && selected.equals(vault);
                    if (!valid) remote.delete();
                    return valid;
                });
        });
    }

    private void changeVaultProtection(File selected, int filter, boolean recovery,
                                       String existing, String generated) {
        String action = "Rotate vault key";
        page(action, () -> {
            if (generated == null) vaultSettings(filter);
            else changeVaultProtection(selected, filter, recovery, existing, null);
        });
        body.addView(label("Vault: " + title(selected), 18));
        body.addView(secondary("Rotating the key re-encrypts this vault with a new key.\nDo this if you think the current key may have been exposed. Other devices will need to recover the vault or pair again."));
        EditText wordsInput;
        android.widget.CheckBox saved = new android.widget.CheckBox(this);
        if (recovery && generated == null) {
            LinearLayout inputRow = row();
            inputRow.setGravity(Gravity.CENTER_VERTICAL);
            wordsInput = input(inputRow, "Current Recovery Words", existing, true);
            LinearLayout.LayoutParams fieldLayout = (LinearLayout.LayoutParams) wordsInput.getLayoutParams();
            fieldLayout.width = 0;
            fieldLayout.weight = 1;
            wordsInput.setLayoutParams(fieldLayout);
            inputRow.addView(iconButton(android.R.drawable.ic_menu_camera, "Load Recovery Words QR", view ->
                loadWords(scanned -> attempt(() -> resumeVault(selected, () -> changeVaultProtection(selected, filter,
                    true, scanned.isEmpty() ? wordsInput.getText().toString() : scanned, null))))), iconSize());
            body.addView(secondary("The words you already saved will still recover the updated vault."));
            TextView alternative = secondary("OR");
            alternative.setGravity(Gravity.CENTER);
            body.addView(alternative);
            actionButton(row(), "Generate 24 new Recovery Words", () -> changeVaultProtection(selected, filter, true,
                wordsInput.getText().toString(),
                (String) Core.run(0, "generateWords")), false);
            TextView hint = secondary("Save the new words. You’ll need them to recover the updated vault.");
            hint.setGravity(Gravity.CENTER);
            body.addView(hint);
        } else {
            wordsInput = null;
        }
        if (generated != null) {
            recoveryWordsActions(generated, () -> shareRecoveryWordsPdf(selected, generated));
            saved.setText("I saved the new Recovery Words");
            body.addView(saved);
        }
        primary(action, () -> {
            if (session == 0 || !selected.equals(vault) || multiKey == null || syncing) {
                throw new IllegalStateException("Unlock the vault and finish syncing before changing its protection.");
            }
            String words = generated != null ? generated : wordsInput == null ? null
                : wordsInput.getText().toString().trim().replaceAll("\\s+", " ");
            if (generated != null && !saved.isChecked()) throw new IllegalStateException("Save the new Recovery Words first.");
            JSONObject request = new JSONObject().put("words", words).put("reuse", wordsInput != null);
            CloudStore connection = new CloudStore(this, selected);
            long active = Core.cloneSession(session);
            if (active == 0) throw new IllegalStateException("Could not open this vault.");
            byte[] archiveKey = multiKey.clone();
            background(action, () -> {
                try {
                    if (connection.connected()) CloudStore.sync(connection, active);
                    connection.requireWritable();
                    Core.run(active, "changeVaultProtection", Core.keyText(archiveKey), request.toString());
                } finally {
                    Arrays.fill(archiveKey, (byte) 0);
                }
            }, () -> {
                long previous = session;
                session = active;
                Core.close(previous);
                scheduleSync();
                vaultSettings(filter);
            }, () -> { Core.close(active); vaultSettings(filter); }, () -> {
                boolean valid = !isDestroyed() && foreground && session != 0 && selected.equals(vault);
                if (!valid) Core.close(active);
                return valid;
            });
        });
    }

    private void recoveryWordsActions(String words, Action sharePdf) {
        LinearLayout field = row();
        field.setGravity(Gravity.CENTER_VERTICAL);
        field.setBackground(surface(surfaceColor));
        TextView phrase = label("••••••••", 16);
        phrase.setPadding(dp(12), dp(10), 0, dp(10));
        phrase.setContentDescription("Recovery Words hidden");
        field.addView(phrase, new LinearLayout.LayoutParams(0, -2, 1));
        String show = "Show Recovery Words", hide = "Hide Recovery Words";
        ImageButton visibility = iconButton(android.R.drawable.ic_menu_view, show, view -> {
            boolean reveal = !words.contentEquals(phrase.getText());
            phrase.setText(reveal ? words : "••••••••");
            phrase.setContentDescription(reveal ? null : "Recovery Words hidden");
            view.setContentDescription(reveal ? hide : show);
            view.setTooltipText(reveal ? hide : show);
        });
        field.addView(visibility, iconSize());
        LinearLayout actions = row();
        actionButton(actions, "Copy", () -> copy(words), false);
        actionButton(actions, "Share PDF", () -> {
            if (words.contentEquals(phrase.getText())) visibility.performClick();
            sharePdf.run();
        }, false);
        body.addView(secondary("The PDF is unencrypted. Store it somewhere safe."));
    }

    private void testWords(File selected, String preset, int filter) {
        page("Test Recovery Words", () -> {
            if (session == 0) home(); else vaultSettings(filter);
        });
        body.addView(label("Vault · " + title(selected), 18));
        EditText words = input("Recovery Words", preset, true);
        button("Load Recovery Words QR", () -> loadWords(scanned -> testWords(selected, scanned, filter)));
        primary("Test Recovery Words", () -> {
            String phrase = words.getText().toString().trim().replaceAll("\\s+", " ");
            core("verifyWords", selected.getPath(), phrase);
            words.setText("");
            show(new AlertDialog.Builder(this).setTitle("Recovery Words match this vault.")
                .setMessage("The PDF is unencrypted. Store it somewhere safe.")
                .setNegativeButton("Done", null)
                .setPositiveButton("Share PDF", (dialog, button) -> attempt(() -> shareRecoveryWordsPdf(selected, phrase))));
        });
    }

    private void shareRecoveryWordsPdf(File selected, String words) throws Exception {
        CloudStore store = new CloudStore(this, selected);
        String location = store.connected() ? RecoveryWordsPdf.cloudLocation(store.read().getJSONObject("config")) : null;
        java.io.ByteArrayOutputStream pdf = new java.io.ByteArrayOutputStream();
        RecoveryWordsPdf.write(pdf, words, "Vault  " + title(selected), location);
        Uri uri = QrImageProvider.createPdf(this, pdf.toByteArray());
        Intent share = new Intent(Intent.ACTION_SEND).setType("application/pdf")
            .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        share.setClipData(ClipData.newRawUri(RecoveryWordsPdf.FILENAME, uri));
        startActivity(Intent.createChooser(share, null));
    }

    private void deleteVaultForm(File selected, int filter) {
        boolean device = deviceMode();
        page("Delete vault", () -> vaultSettings(filter));
        body.addView(label(title(selected), 18));
        EditText password = device ? null : input("Master password", "", true);
        button("Delete vault", () -> confirm("Delete local vault permanently?", "Delete", () -> {
            if (device) useDevice(key -> deleteVault(selected, Core.keyText(key), true));
            else deleteVault(selected, password.getText().toString(), false);
        }));
    }

    private void deleteVault(File selected, String secret, boolean device) {
        lock();
        background("Deleting vault", () -> {
            synchronized (CloudStore.class) {
                Core.run(0, "deleteVault", selected.getPath(), secret, device ? "device" : "");
                new CloudStore(this, selected).disconnect();
                getSharedPreferences("autofill", MODE_PRIVATE).edit().remove(selected.getName()).apply();
            }
        }, this::home, this::home);
    }

    private void exportForm(File source, Uri target, boolean json) {
        page(json ? "Export unencrypted JSON" : "Export encrypted vault", this::home);
        boolean device = deviceMode();
        EditText password = device ? null : input("Master password", "", true);
        primary("Export", () -> {
            if (device) useDevice(key -> runExport(source, target, json, Core.keyText(key), true));
            else runExport(source, target, json, password.getText().toString(), false);
        });
    }

    private void runExport(File source, Uri target, boolean json, String secret, boolean device) {
        background("Exporting vault", () -> {
                if (!json && cloudCopiesDirectory().equals(source.getParentFile())) {
                    if (!device) Core.run(0, "archiveKey", secret);
                    Core.run(0, "vaultInfo", source.getPath());
                    try (OutputStream output = getContentResolver().openOutputStream(target, "wt")) {
                        if (output == null) throw new IOException("Could not open the export destination.");
                        Files.copy(source.toPath(), output);
                    }
                    return;
                }
                if (device) {
                    byte[] key = android.util.Base64.decode(secret, android.util.Base64.DEFAULT);
                    try { Core.close(Core.unlock(source.getPath(), key)); }
                    finally { Arrays.fill(key, (byte) 0); }
                } else Core.close(Core.unlock(source.getPath(), secret, ""));
                try (android.os.ParcelFileDescriptor output = getContentResolver().openFileDescriptor(target, "wt")) {
                    if (output == null) throw new IOException("Could not open the export destination.");
                    Core.run(0, json ? "exportJson" : "exportVault", source.getPath(), secret,
                        Integer.toString(output.getFd()), device ? "device" : "");
                }
            }, () -> {
                home();
                show(new AlertDialog.Builder(this).setMessage("Export complete.").setPositiveButton("Done", null));
            }, () -> exportForm(source, target, json));
    }

    private String searchText(JSONObject entry) {
        StringBuilder text = new StringBuilder(entry.optString("title"));
        JSONArray tags = entry.optJSONArray("tags");
        for (int i = 0; i < tags.length(); i++) text.append(' ').append(tags.optString(i));
        JSONArray sections = entry.optJSONArray("sections");
        for (int i = 0; i < sections.length(); i++) {
            JSONObject section = sections.optJSONObject(i);
            text.append(' ').append(section.optString("title"));
            JSONArray fields = section.optJSONArray("fields");
            for (int j = 0; j < fields.length(); j++) {
                JSONObject field = fields.optJSONObject(j);
                text.append(' ').append(field.optString("label"));
                if (!field.optString("kind").equals("OneTimeCode")) text.append(' ').append(field.optString("value"));
            }
        }
        return text.toString();
    }

    private boolean hasCode(JSONObject entry) {
        JSONArray sections = entry.optJSONArray("sections");
        for (int i = 0; i < sections.length(); i++) {
            JSONArray fields = sections.optJSONObject(i).optJSONArray("fields");
            for (int j = 0; j < fields.length(); j++) {
                if (fields.optJSONObject(j).optString("kind").equals("OneTimeCode")) return true;
            }
        }
        return false;
    }

    private void detail(JSONObject entry, int filter) throws Exception {
        detail(entry, filter, java.util.Collections.emptySet(), () -> entries(filter));
    }

    private void detail(JSONObject entry, int filter, java.util.Set<String> auditedFields, Action returnToList) throws Exception {
        page("", returnToList);
        boolean favorite = entry.optBoolean("favorite");
        toolbarIcon(iconResource(favorite ? "nav_favorite_filled" : "nav_favorite"),
            favorite ? "Remove from favorites" : "Add to favorites", () -> {
            JSONObject updated = new JSONObject(entry.toString()).put("favorite", !favorite);
            detail((JSONObject) core("save", updated.toString(), ""), filter, auditedFields, returnToList);
        });
        toolbarIcon(iconResource("nav_copy"), "Duplicate entry",
            () -> show(new AlertDialog.Builder(this).setTitle("Duplicate entry")
                .setItems(new String[]{"Fields only", "Fields and values"}, (dialog, option) -> attempt(() ->
                    edit((JSONObject) core("duplicate", entry.toString(), option == 0 ? "fieldsOnly" : ""), filter, false)))
                .setNegativeButton("Cancel", null)));
        toolbarIcon(iconResource("nav_move"), "Move to vault", () -> {
            if (localVaults().length > 1) chooseDestination(entry, filter);
            else show(new AlertDialog.Builder(this).setMessage("Add another vault to move this entry.")
                .setPositiveButton("OK", null));
        });
        toolbarIcon(android.R.drawable.ic_menu_edit, "Edit", () -> edit(entry, filter, true));
        ImageButton trash = iconButton(iconResource("nav_trash"), "Move to Trash", view ->
            confirm("Move entry to Trash?", "Move to Trash", () -> {
                core("delete", entry.getString("id"), "");
                returnToList.run();
            }));
        trash.setImageTintList(ColorStateList.valueOf(appearance == FlowView.Theme.PAPER ? 0xffaa343f : 0xffe26b70));
        toolbar.addView(trash, iconSize());
        LinearLayout hero = row();
        hero.setGravity(Gravity.CENTER_VERTICAL);
        hero.setPadding(dp(4), dp(8), dp(4), dp(16));
        hero.addView(entryIconView(entry, 58), new LinearLayout.LayoutParams(dp(58), dp(58)));
        LinearLayout identity = column();
        identity.setFocusableInTouchMode(false);
        identity.setPadding(dp(14), 0, 0, 0);
        TextView heading = label(entry.optString("title"), 24);
        heading.setTypeface(headingFont);
        heading.setAccessibilityHeading(true);
        identity.addView(heading);
        identity.addView(secondary(title(vault)));
        hero.addView(identity, new LinearLayout.LayoutParams(0, -2, 1));
        JSONArray tags = entry.getJSONArray("tags");
        if (tags.length() > 0) {
            ArrayList<String> names = new ArrayList<>();
            for (int i = 0; i < tags.length(); i++) names.add(tags.getString(i));
            body.addView(secondary(String.join("  ·  ", names)));
        }
        JSONArray sections = entry.getJSONArray("sections");
        for (int i = 0; i < sections.length(); i++) {
            JSONObject group = sections.getJSONObject(i);
            JSONArray fields = group.getJSONArray("fields");
            if (fields.length() == 0) continue;
            LinearLayout card = section(body, group.getString("title"));
            for (int j = 0; j < fields.length(); j++) {
                if (j > 0) divider(card);
                JSONObject field = fields.getJSONObject(j);
                String kind = field.getString("kind"), value = field.getString("value");
                LinearLayout fieldContainer = card;
                if (kind.equals("Secret") && auditedFields.contains(field.optString("id"))) {
                    fieldContainer = column();
                    GradientDrawable outline = new GradientDrawable();
                    outline.setColor(android.graphics.Color.TRANSPARENT);
                    outline.setCornerRadius(dp(8));
                    outline.setStroke(dp(2), 0xfff26f6f);
                    fieldContainer.setBackground(outline);
                    fieldContainer.setPadding(dp(6), dp(3), dp(6), dp(3));
                    card.addView(fieldContainer, new LinearLayout.LayoutParams(-1, -2));
                }
                TextView fieldLabel = secondary(field.getString("label"));
                fieldLabel.setTypeface(interfaceFont);
                fieldContainer.addView(fieldLabel);
                if (kind.equals("OneTimeCode")) {
                    code(fieldContainer, value);
                    continue;
                }
                boolean secret = kind.equals("Secret") || kind.equals("Sensitive");
                LinearLayout line = new LinearLayout(this);
                line.setGravity(Gravity.CENTER_VERTICAL);
                fieldContainer.addView(line);
                TextView text = label(secret && !value.isEmpty() ? "••••••••" : value, 17);
                if (secret) text.setTypeface(codeFont);
                line.addView(text, new LinearLayout.LayoutParams(0, -2, 1));
                if (!value.isEmpty()) {
                    if (secret) line.addView(iconButton(android.R.drawable.ic_menu_view, "Show or hide value", v ->
                        text.setText(text.getText().toString().equals(value) ? "••••••••" : value)), iconSize());
                    if ("Url".equals(kind) || "Email".equals(kind)) line.addView(iconButton(android.R.drawable.ic_menu_send,
                        "Open " + field.optString("label"), v -> attempt(() -> openEntryLink(kind, value))), iconSize());
                    line.addView(iconButton(iconResource("nav_copy"), "Copy " + field.getString("label"),
                        v -> copy(value)), iconSize());
                }
            }
        }
        JSONArray passkeys = entry.getJSONArray("passkeys");
        if (passkeys.length() == 0) return;
        LinearLayout passkeyCard = section(body, "Passkeys");
        for (int i = 0; i < passkeys.length(); i++) {
            if (i > 0) divider(passkeyCard);
            JSONObject passkey = passkeys.getJSONObject(i);
            passkeyCard.addView(label(passkey.getString("relying_party") + " · " + passkey.getString("user_name"), 15));
            int index = i;
            actionButton(passkeyCard, "Remove passkey", () -> confirm("Remove this passkey?", "Remove", () -> {
                JSONObject updated = new JSONObject(entry.toString());
                updated.getJSONArray("passkeys").remove(index);
                detail((JSONObject) core("save", updated.toString(), ""), filter, auditedFields, returnToList);
            }), false);
        }
    }

    private void openEntryLink(String kind, String value) throws Exception {
        if ("Email".equals(kind)) {
            startActivity(new Intent(Intent.ACTION_SENDTO, Uri.fromParts("mailto", value, null)));
            return;
        }
        java.net.URI url = java.net.URI.create(value.contains("://") ? value : "https://" + value);
        if (url.getHost() == null || url.getUserInfo() != null ||
            !("https".equalsIgnoreCase(url.getScheme()) || "http".equalsIgnoreCase(url.getScheme()))) {
            throw new IOException("Enter a valid website address.");
        }
        startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(url.toASCIIString())));
    }

    private void chooseDestination(JSONObject entry, int filter) {
        File[] targets = localVaults();
        Arrays.sort(targets, Comparator.comparing(File::getName, String.CASE_INSENSITIVE_ORDER));
        page("Move to vault", () -> detail(entry, filter));
        for (File target : targets) {
            actionButton(body, title(target), () -> moveForm(entry, target, filter), false)
                .setEnabled(!target.equals(vault));
        }
    }

    private void moveForm(JSONObject entry, File target, int filter) {
        page("Move to " + title(target), () -> chooseDestination(entry, filter));
        boolean device = deviceMode();
        EditText password = device ? null : input("Master password", "", true);
        primary("Move entry", () -> {
            new CloudStore(this, vault).requireWritable();
            new CloudStore(this, target).requireWritable();
            if (device) useDevice(key -> moveEntry(entry, target, filter, "", key.clone()));
            else moveEntry(entry, target, filter, password.getText().toString(), null);
        });
    }

    private void moveEntry(JSONObject entry, File target, int filter, String secret, byte[] key) {
            long source = session;
            File sourceFile = vault;
            session = 0;
            interruptedUnlock = false;
            background("Moving entry", () -> {
                long destination = 0;
                try {
                    destination = key == null ? Core.unlock(target.getPath(), secret, "") : Core.unlock(target.getPath(), key);
                    Core.move(source, destination, entry.getString("id"));
                } finally {
                    Core.close(destination);
                    if (key != null) Arrays.fill(key, (byte) 0);
                }
            }, () -> entries(filter), () -> detail(entry, filter), () -> {
                if (isDestroyed() || !foreground || interruptedUnlock) {
                    Core.close(source);
                    return false;
                }
                session = source;
                vault = sourceFile;
                return true;
            });
    }

    private void code(LinearLayout parent, String value) {
        TextView code = label("", 23);
        code.setTypeface(codeFont);
        LinearLayout line = new LinearLayout(this);
        line.setGravity(Gravity.CENTER_VERTICAL);
        line.setPadding(dp(12), 0, 0, dp(4));
        parent.addView(line);
        line.addView(code, new LinearLayout.LayoutParams(0, -2, 1));
        line.addView(iconButton(iconResource("nav_copy"), "Copy code", v ->
            attempt(() -> copy(((JSONObject) core("totp", value, "")).getString("code")))), iconSize());
        ticks.post(new Runnable() {
            @Override public void run() {
                try {
                    JSONObject current = (JSONObject) core("totp", value, "");
                    code.setText(current.getString("code") + "   " + current.getInt("remaining") + "s");
                    ticks.postDelayed(this, 1000);
                } catch (Exception error) {
                    code.setText("Code unavailable");
                }
            }
        });
    }

    private void edit(JSONObject original, int filter, boolean existing) throws Exception {
        new CloudStore(this, vault).requireWritable();
        Action cancel = existing ? () -> detail(original, filter) : () -> entries(filter);
        String initial = original.toString();
        editDraft(new JSONObject(initial), initial, filter, existing, cancel);
    }

    private static JSONObject newField(String kind, String label) throws Exception {
        return new JSONObject().put("id", java.util.UUID.randomUUID().toString())
            .put("kind", kind).put("label", label).put("value", "");
    }

    private void editDraft(JSONObject draft, String initial, int filter, boolean existing, Action cancel) throws Exception {
        page(existing ? "Edit entry" : "New entry", cancel);
        ScrollView editorScroll = activeScroll;
        LinearLayout form = body;
        body = section(form, "");
        EditText name = input("Name", draft.getString("title"), false);
        java.util.Set<String> tags = entryTags(draft);
        ArrayList<Action> readInputs = new ArrayList<>();
        Action collect = () -> {
            draft.put("title", name.getText().toString());
            draft.put("tags", new JSONArray(tags));
            for (Action read : readInputs) read.run();
        };
        Action redraw = () -> {
            int offset = editorScroll.getScrollY();
            editDraft(draft, initial, filter, existing, cancel);
            ScrollView updated = activeScroll;
            updated.post(() -> updated.scrollTo(0, offset));
        };
        back = () -> {
            boolean changed;
            try { collect.run(); changed = !initial.equals(draft.toString()); }
            catch (Exception invalidDraft) { changed = true; }
            if (changed) confirm("Discard changes?", "Discard", cancel);
            else cancel.run();
        };
        android.widget.HorizontalScrollView tagScroll = new android.widget.HorizontalScrollView(this);
        tagScroll.setHorizontalScrollBarEnabled(false);
        LinearLayout chips = new LinearLayout(this);
        tagScroll.addView(chips);
        body.addView(tagScroll);
        for (String tag : tags) {
            Button chip = actionButton(chips, "#" + tag + " ×", () -> { tags.remove(tag); collect.run(); redraw.run(); }, false);
            chip.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
            chip.setContentDescription("Remove tag " + tag);
        }
        Button tagPicker = actionButton(chips, "Add tag", () -> chooseEntryTag(tags, collect, redraw), false);
        tagPicker.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
        JSONArray sections = draft.getJSONArray("sections");
        for (int i = 0; i < sections.length(); i++) {
            JSONObject section = sections.getJSONObject(i);
            LinearLayout sectionCard = section(form, i == 0 ? "Fields" : "");
            body = sectionCard;
            if (i > 0) {
                int index = i;
                LinearLayout header = row();
                header.setGravity(Gravity.CENTER_VERTICAL);
                header.addView(reorderHandle(sections, index, true, "section", collect, redraw), iconSize());
                EditText title = input(header, "Section name", section.getString("title"), false);
                title.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
                readInputs.add(() -> section.put("title", title.getText().toString()));
                reorderTarget(sectionCard, sections, index, true, collect, redraw);
                button("Remove section", () -> confirm("Remove this section and its fields?", "Remove", () -> {
                    collect.run();
                    sections.remove(index);
                    redraw.run();
                }));
            }
            JSONArray fields = section.getJSONArray("fields");
            for (int j = 0; j < fields.length(); j++) {
                if (j > 0) divider(sectionCard);
                body = column();
                body.setFocusableInTouchMode(false);
                sectionCard.addView(body, new LinearLayout.LayoutParams(-1, -2));
                reorderTarget(body, fields, j, false, collect, redraw);
                JSONObject field = fields.getJSONObject(j);
                String kind = field.getString("kind");
                String fieldName = field.getString("label");
                LinearLayout header = row();
                header.setGravity(Gravity.CENTER_VERTICAL);
                header.addView(reorderHandle(fields, j, false, fieldName.isEmpty() ? "field" : fieldName, collect, redraw), iconSize());
                EditText label = input(header, "Field name", fieldName, false);
                label.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
                label.setTypeface(interfaceFont);
                readInputs.add(() -> field.put("label", label.getText().toString()));
                if (kind.equals("OneTimeCode")) {
                    editCode(field, readInputs);
                    File selectedVault = vault;
                    button("Scan one-time code QR", () -> {
                        collect.run();
                        totpReceiver = scanned -> attempt(() -> resumeVault(selectedVault, () -> {
                            if (scanned != null) {
                                try { field.put("value", Core.run(0, "totpFromQR", scanned).toString()); }
                                catch (Exception error) { redraw.run(); showError(error); return; }
                            }
                            redraw.run();
                        }));
                        startActivityForResult(new Intent(this, QrScannerActivity.class)
                            .putExtra("prefix", "otpauth://"), SCAN_TOTP);
                    });
                } else {
                    boolean secret = kind.equals("Secret") || kind.equals("Sensitive");
                    EditText value;
                    if (secret) {
                        LinearLayout controls = row();
                        controls.setGravity(Gravity.CENTER_VERTICAL);
                        value = input(controls, fieldName, field.getString("value"), true);
                        value.setTypeface(codeFont);
                        value.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
                        controls.addView(iconButton(android.R.drawable.ic_menu_view, "Show or hide value",
                            v -> togglePassword(value)), iconSize());
                        if (kind.equals("Secret")) {
                            controls.addView(iconButton(iconResource("nav_generate"), "Generate password",
                                v -> attempt(() -> generatePassword(value))), iconSize());
                            PasswordStrengthBar bar = strengthBar(body);
                            bar.evaluate(value.getText());
                            value.addTextChangedListener(new TextWatcher() {
                                public void beforeTextChanged(CharSequence text, int start, int count, int after) {}
                                public void onTextChanged(CharSequence text, int start, int before, int count) {
                                    bar.evaluate(text);
                                }
                                public void afterTextChanged(Editable text) {}
                            });
                        }
                    } else {
                        value = input(fieldName, field.getString("value"), false);
                    }
                    if (kind.equals("Multiline")) {
                        value.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
                        value.setMinLines(2);
                    }
                    readInputs.add(() -> field.put("value", value.getText().toString()));
                }
                int index = j;
                LinearLayout fieldActions = row();
                int kindIndex = Arrays.asList(FIELD_KINDS).indexOf(kind);
                fieldActions.addView(iconButton(fieldTypeIcon(kindIndex),
                    "Field type: " + FIELD_LABELS[Math.max(0, kindIndex)],
                    view -> chooseFieldType(fields, field, collect, redraw)), iconSize());
                actionButton(fieldActions, "Remove field", () -> {
                    collect.run();
                    fields.remove(index);
                    redraw.run();
                }, false);
            }
            body = sectionCard;
            Button addField = actionButton(sectionCard, "Add field", () -> chooseFieldType(fields, null, collect, redraw), false);
            reorderTarget(addField, fields, fields.length(), false, collect, redraw);
        }
        body = form;
        button("Add section", () -> {
            collect.run();
            sections.put(new JSONObject().put("id", java.util.UUID.randomUUID().toString())
                .put("title", "").put("fields", new JSONArray()));
            redraw.run();
        });
        JSONArray passkeys = draft.getJSONArray("passkeys");
        if (passkeys.length() > 0) {
            LinearLayout passkeyCard = section(form, "Passkeys");
            for (int i = 0; i < passkeys.length(); i++) {
                int index = i;
                JSONObject passkey = passkeys.getJSONObject(index);
                passkeyCard.addView(label(passkey.optString("relying_party") + " · " + passkey.optString("user_name"), 15));
                actionButton(passkeyCard, "Remove passkey", () -> confirm("Remove this passkey?", "Remove", () -> {
                    collect.run();
                    passkeys.remove(index);
                    redraw.run();
                }), false);
            }
        }
        toolbarIcon(iconResource("nav_nerd"), "Nerd mode", () -> {
            collect.run();
            nerd(draft, filter, redraw, parsed -> editDraft(parsed, initial, filter, existing, cancel));
        });
        toolbarIcon(iconResource("nav_check"), "Save", () -> {
            collect.run();
            save(draft, filter);
        });
    }

    private void chooseEntryTag(java.util.Set<String> tags, Action collect, Action redraw) throws Exception {
        java.util.Set<String> available = new java.util.TreeSet<>(String.CASE_INSENSITIVE_ORDER);
        JSONArray entries = ((JSONObject) core("entries", "", "")).getJSONArray("entries");
        for (int i = 0; i < entries.length(); i++) available.addAll(entryTags(entries.getJSONObject(i)));
        available.removeIf(tags::contains);
        String[] options = available.toArray(new String[0]);
        show(new AlertDialog.Builder(this).setTitle("Add tag").setItems(options, (dialog, index) -> attempt(() -> {
            tags.add(options[index]);
            collect.run();
            redraw.run();
        })).setPositiveButton("New tag", (dialog, which) -> {
            EditText input = new EditText(this);
            input.setSingleLine(true);
            input.setHint("Tag name");
            show(new AlertDialog.Builder(this).setTitle("New tag").setView(input).setNegativeButton("Cancel", null)
                .setPositiveButton("Add", (editor, button) -> attempt(() -> {
                    String tag = input.getText().toString().trim().replaceFirst("^#", "");
                    if (tag.isEmpty() || tag.chars().anyMatch(Character::isWhitespace)) throw new IOException("Enter a tag without spaces.");
                    tags.add(tag);
                    collect.run();
                    redraw.run();
                })));
        }).setNegativeButton("Cancel", null));
    }

    private static final class EditorDrag {
        final JSONArray values;
        final int index;
        final boolean section;

        EditorDrag(JSONArray values, int index, boolean section) {
            this.values = values;
            this.index = index;
            this.section = section;
        }
    }

    private ImageButton reorderHandle(JSONArray values, int index, boolean section, String name, Action collect, Action redraw) {
        EditorDrag drag = new EditorDrag(values, index, section);
        ImageButton handle = iconButton(iconResource("nav_drag"), "Reorder " + name, view -> {
            int first = section ? 1 : 0;
            if (values.length() - first < 2) return;
            PopupMenu menu = new PopupMenu(this, view);
            if (index > first) menu.getMenu().add(0, index - 1, 0, "Move up");
            if (index + 1 < values.length()) menu.getMenu().add(0, index + 2, 1, "Move down");
            menu.setOnMenuItemClickListener(item -> {
                attempt(() -> dropEditorItem(drag, values, item.getItemId(), collect, redraw));
                return true;
            });
            menu.show();
        });
        handle.setImageTintList(ColorStateList.valueOf(appearance.dim));
        handle.setOnLongClickListener(view -> view.startDragAndDrop(null, new View.DragShadowBuilder(view), drag, 0));
        float[] down = {0, 0};
        int slop = android.view.ViewConfiguration.get(this).getScaledTouchSlop();
        handle.setOnTouchListener((view, event) -> {
            if (event.getActionMasked() == android.view.MotionEvent.ACTION_DOWN) {
                down[0] = event.getX();
                down[1] = event.getY();
                view.getParent().requestDisallowInterceptTouchEvent(true);
            } else if (event.getActionMasked() == android.view.MotionEvent.ACTION_MOVE
                && Math.hypot(event.getX() - down[0], event.getY() - down[1]) > slop) {
                return view.startDragAndDrop(null, new View.DragShadowBuilder(view), drag, 0);
            } else if (event.getActionMasked() == android.view.MotionEvent.ACTION_UP
                || event.getActionMasked() == android.view.MotionEvent.ACTION_CANCEL) {
                view.getParent().requestDisallowInterceptTouchEvent(false);
            }
            return false;
        });
        return handle;
    }

    private void reorderTarget(View view, JSONArray destination, int index, boolean section, Action collect, Action redraw) {
        view.setOnDragListener((target, event) -> {
            if (!(event.getLocalState() instanceof EditorDrag)) return false;
            EditorDrag drag = (EditorDrag) event.getLocalState();
            if (drag.section != section) return false;
            switch (event.getAction()) {
                case android.view.DragEvent.ACTION_DRAG_ENTERED:
                    target.setForeground(surface(accentColor & 0x00ffffff | 0x22000000));
                    break;
                case android.view.DragEvent.ACTION_DRAG_EXITED:
                case android.view.DragEvent.ACTION_DRAG_ENDED:
                    target.setForeground(null);
                    break;
                case android.view.DragEvent.ACTION_DROP:
                    target.setForeground(null);
                    int position = index + (index < destination.length() && event.getY() >= target.getHeight() / 2f ? 1 : 0);
                    attempt(() -> dropEditorItem(drag, destination, position, collect, redraw));
                    break;
            }
            return true;
        });
    }

    private void dropEditorItem(EditorDrag drag, JSONArray destination, int position, Action collect, Action redraw) throws Exception {
        boolean same = drag.values == destination;
        int target = same && position > drag.index ? position - 1 : position;
        if (same && target == drag.index) return;
        JSONObject item = drag.values.getJSONObject(drag.index);
        if (!same && "OneTimeCode".equals(item.optString("kind"))) {
            for (int index = 0; index < destination.length(); index++) {
                if ("OneTimeCode".equals(destination.getJSONObject(index).optString("kind"))) {
                    throw new IOException("Only one one-time code is allowed per section.");
                }
            }
        }
        collect.run();
        drag.values.remove(drag.index);
        for (int index = destination.length(); index > target; index--) {
            destination.put(index, destination.get(index - 1));
        }
        destination.put(target, item);
        redraw.run();
    }

    private int fieldTypeIcon(int index) {
        switch (Math.max(0, index)) {
            case 1: return iconResource("field_password");
            case 2: return android.R.drawable.ic_lock_lock;
            case 3: return android.R.drawable.ic_menu_agenda;
            case 4: return android.R.drawable.ic_menu_share;
            case 5: return android.R.drawable.ic_dialog_email;
            case 6: return android.R.drawable.ic_lock_idle_alarm;
            default: return android.R.drawable.ic_menu_edit;
        }
    }

    private void chooseFieldType(JSONArray fields, JSONObject edited, Action collect, Action redraw) {
        LinearLayout options = column();
        options.setPadding(dp(12), dp(6), dp(12), dp(10));
        AlertDialog picker = new AlertDialog.Builder(this).setCancelable(false).setTitle("Field type").setView(options)
            .setNegativeButton("Cancel", null).create();
        for (int i = 0; i < FIELD_KINDS.length; i++) {
            String kind = FIELD_KINDS[i], name = FIELD_LABELS[i];
            boolean selected = edited != null && kind.equals(edited.optString("kind"));
            Button row = actionButton(options, name, () -> {
                collect.run();
                if (edited == null) {
                    fields.put(newField(kind, kind.equals("Text") ? "New field" : name));
                } else {
                    String previous = edited.getString("kind");
                    if (!previous.equals(kind)) {
                        if ("New field".equals(edited.getString("label"))) edited.put("label", name);
                        if ("OneTimeCode".equals(previous) || "OneTimeCode".equals(kind)) edited.put("value", "");
                        edited.put("kind", kind);
                    }
                }
                picker.dismiss();
                redraw.run();
            }, false);
            android.graphics.drawable.Drawable icon = tintedIcon(fieldTypeIcon(i));
            icon.setBounds(0, 0, dp(20), dp(20));
            android.graphics.drawable.Drawable check = selected ? tintedIcon(iconResource("nav_check")) : null;
            if (check != null) check.setBounds(0, 0, dp(18), dp(18));
            row.setCompoundDrawablePadding(dp(12));
            row.setCompoundDrawablesRelative(icon, null, check, null);
            row.setSelected(selected);
            if ("OneTimeCode".equals(kind) && !selected) {
                for (int j = 0; j < fields.length(); j++) {
                    if ("OneTimeCode".equals(fields.optJSONObject(j).optString("kind"))) row.setEnabled(false);
                }
            }
        }
        dialog = picker;
        picker.show();
    }

    private void editCode(JSONObject field, ArrayList<Action> readInputs) throws Exception {
        String stored = field.getString("value");
        JSONObject config = stored.isEmpty() ? new JSONObject() : new JSONObject(stored);
        EditText secret = input("Base32 key", config.optString("secret"), true);
        String[] algorithms = {"SHA1", "SHA256", "SHA512"};
        android.widget.Spinner algorithm = new android.widget.Spinner(this);
        algorithm.setContentDescription("Algorithm");
        algorithm.setAdapter(new android.widget.ArrayAdapter<>(this,
            android.R.layout.simple_spinner_dropdown_item, algorithms));
        algorithm.setSelection(Math.max(0, Arrays.asList(algorithms).indexOf(config.optString("algorithm"))));
        body.addView(algorithm);
        EditText digits = numeric("Digits", config.optString("digits", "6"));
        EditText period = numeric("Period (seconds)", config.optString("period", "30"));
        EditText epoch = numeric("Epoch", config.optString("epoch", "0"));
        readInputs.add(() -> {
            String key = secret.getText().toString().trim();
            if (key.isEmpty()) { field.put("value", ""); return; }
            try {
                field.put("value", new JSONObject().put("secret", key)
                    .put("algorithm", algorithms[algorithm.getSelectedItemPosition()])
                    .put("digits", Integer.parseInt(digits.getText().toString()))
                    .put("period", Long.parseLong(period.getText().toString()))
                    .put("epoch", new java.math.BigInteger(epoch.getText().toString())).toString());
            } catch (NumberFormatException error) {
                throw new IOException("Enter valid numbers for digits, period and epoch.");
            }
        });
    }

    private EditText numeric(String label, String value) {
        EditText field = input(label, value, false);
        field.setContentDescription(label);
        field.setInputType(InputType.TYPE_CLASS_NUMBER);
        return field;
    }

    private void generatePassword(EditText destination) throws Exception {
        String[] appliedSymbols = {(String) Core.run(0, "passwordSymbols")};
        LinearLayout form = column();
        form.setPadding(dp(20), 0, dp(20), dp(12));
        ScrollView scroll = new ScrollView(this);
        scroll.addView(form);

        LinearLayout previewRow = new LinearLayout(this);
        previewRow.setGravity(Gravity.CENTER_VERTICAL);
        form.addView(previewRow);
        TextView preview = label("", 17);
        preview.setTypeface(codeFont);
        previewRow.addView(preview, new LinearLayout.LayoutParams(0, -2, 1));
        PasswordStrengthBar score = strengthBar(form);
        TextView lengthLabel = label("Length: 20", 14);
        form.addView(lengthLabel);
        SeekBar length = new SeekBar(this);
        length.setMax(38);
        length.setProgress(10);
        length.setContentDescription("Password length");
        length.setProgressTintList(ColorStateList.valueOf(accentColor));
        length.setThumbTintList(ColorStateList.valueOf(accentColor));
        form.addView(length);

        LinearLayout letters = new LinearLayout(this);
        form.addView(letters);
        CheckBox uppercase = generatorOption(letters, "A–Z", true);
        uppercase.setContentDescription("Uppercase letters");
        CheckBox lowercase = generatorOption(letters, "a–z", true);
        lowercase.setContentDescription("Lowercase letters");
        LinearLayout kinds = new LinearLayout(this);
        form.addView(kinds);
        CheckBox digits = generatorOption(kinds, "Digits", true);
        CheckBox pronounceable = generatorOption(kinds, "Pronounceable", false);

        LinearLayout symbolsRow = new LinearLayout(this);
        symbolsRow.setGravity(Gravity.CENTER_VERTICAL);
        form.addView(symbolsRow);
        CheckBox symbols = generatorOption(symbolsRow, "Symbols", true);
        symbols.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
        EditText allowed = input(symbolsRow, "No symbols", appliedSymbols[0], false);
        allowed.setSingleLine(true);
        allowed.setTypeface(codeFont);
        allowed.setContentDescription("Allowed characters for symbols");
        allowed.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1));
        TextView feedback = secondary("");
        feedback.setVisibility(View.GONE);
        feedback.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        form.addView(feedback);

        show(new AlertDialog.Builder(this).setTitle("Password generator").setView(scroll)
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Use this password", (d, which) -> destination.setText(preview.getText())));
        Button use = dialog.getButton(AlertDialog.BUTTON_POSITIVE);
        java.util.function.Consumer<Boolean> refresh = applySymbols -> {
            noteActivity();
            int size = length.getProgress() + 10;
            lengthLabel.setText("Length: " + size);
            String alphabet = applySymbols ? allowed.getText().toString() : appliedSymbols[0];
            try {
                JSONObject options = new JSONObject().put("length", size)
                    .put("uppercase", uppercase.isChecked()).put("lowercase", lowercase.isChecked())
                    .put("digits", digits.isChecked()).put("pronounceable", pronounceable.isChecked())
                    .put("symbols", symbols.isChecked() ? alphabet : JSONObject.NULL);
                JSONObject result = (JSONObject) Core.run(0, "generatePassword", options.toString());
                preview.setText(result.getString("value"));
                score.setLevel(result.getInt("strengthLevel"));
                if (applySymbols && symbols.isChecked()) appliedSymbols[0] = alphabet;
                use.setEnabled(true);
                boolean pending = symbols.isChecked() && !allowed.getText().toString().equals(appliedSymbols[0]);
                feedback.setText(pending ? "Tap refresh to apply your changes." : "");
                feedback.setVisibility(pending ? View.VISIBLE : View.GONE);
            } catch (Exception error) {
                preview.setText("");
                score.setLevel(0);
                use.setEnabled(false);
                feedback.setText(error.getMessage());
                feedback.setVisibility(View.VISIBLE);
            }
        };
        previewRow.addView(iconButton(android.R.drawable.ic_popup_sync, "Generate another password",
            v -> refresh.accept(true)), iconSize());
        length.setOnSeekBarChangeListener(new SeekBar.OnSeekBarChangeListener() {
            public void onProgressChanged(SeekBar bar, int progress, boolean fromUser) { refresh.accept(false); }
            public void onStartTrackingTouch(SeekBar bar) {}
            public void onStopTrackingTouch(SeekBar bar) {}
        });
        for (CheckBox option : new CheckBox[]{uppercase, lowercase, digits, pronounceable, symbols}) {
            option.setOnCheckedChangeListener((button, checked) -> {
                allowed.setEnabled(symbols.isChecked());
                refresh.accept(false);
            });
        }
        allowed.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence text, int start, int count, int after) {}
            public void onTextChanged(CharSequence text, int start, int before, int count) {
                if (use.isEnabled()) {
                    boolean pending = !text.toString().equals(appliedSymbols[0]);
                    feedback.setText(pending ? "Tap refresh to apply your changes." : "");
                    feedback.setVisibility(pending ? View.VISIBLE : View.GONE);
                }
            }
            public void afterTextChanged(Editable text) {}
        });
        refresh.accept(false);
    }

    private CheckBox generatorOption(LinearLayout row, String title, boolean checked) {
        CheckBox option = new CheckBox(this);
        option.setText(title);
        option.setTextColor(textColor);
        option.setButtonTintList(ColorStateList.valueOf(accentColor));
        option.setMinHeight(dp(44));
        option.setChecked(checked);
        row.addView(option, new LinearLayout.LayoutParams(0, -2, 1));
        return option;
    }

    private PasswordStrengthBar strengthBar(LinearLayout parent) {
        PasswordStrengthBar bar = new PasswordStrengthBar();
        parent.addView(bar, new LinearLayout.LayoutParams(-1, dp(3)));
        bar.setVisibility(View.GONE);
        return bar;
    }

    private final class PasswordStrengthBar extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);
        private int level;

        PasswordStrengthBar() { super(MainActivity.this); }

        void evaluate(CharSequence password) {
            try {
                setLevel(((Number) Core.run(0, "passwordStrength", JSONObject.quote(password.toString()))).intValue());
            } catch (Exception error) {
                setLevel(0);
            }
        }

        void setLevel(int value) {
            level = value;
            setVisibility(level > 0 ? View.VISIBLE : View.GONE);
            setContentDescription(level == 1 ? "Weak password" : level == 2 ? "Medium password strength" : "Strong password");
            invalidate();
        }

        @Override protected void onDraw(Canvas canvas) {
            paint.setColor(level == 1 ? 0xfff26f6f : level == 2 ? 0xffffbf66 : 0xff79ee9c);
            canvas.drawRoundRect(0, 0, getWidth() * level / 3f, getHeight(), dp(2), dp(2), paint);
        }
    }

    private void togglePassword(EditText field) {
        boolean hidden = field.getTransformationMethod() instanceof android.text.method.PasswordTransformationMethod;
        field.setTransformationMethod(hidden ? null : android.text.method.PasswordTransformationMethod.getInstance());
        field.setSelection(field.length());
    }

    private interface ResumeNormalEditor { void show(JSONObject draft) throws Exception; }

    private void nerd(JSONObject draft, int filter, Action cancel, ResumeNormalEditor resume) throws Exception {
        String formatted = (String) core("format", draft.toString(), "");
        page("Nerd mode", cancel);
        EditText editor = input("Nerd mode entry", formatted, false);
        editor.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_FLAG_MULTI_LINE | InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS);
        editor.setTypeface(codeFont);
        editor.setMinLines(8);
        toolbarIcon(iconResource("nav_nerd"), "Back to normal editing", () ->
            resume.show((JSONObject) core("parse", editor.getText().toString(), draft.toString())));
        primary("Save", () -> save((JSONObject) core("parse", editor.getText().toString(), draft.toString()), filter));
        button("Syntax", this::showNerdGuide);
        button("Cancel", cancel);
    }

    private void showNerdGuide() {
        ScrollView scroll = new ScrollView(this);
        LinearLayout content = column();
        content.setPadding(dp(20), dp(6), dp(20), dp(8));
        scroll.addView(content);
        String[][] suffixes = {
            {"! password", "% secret", "# paragraph"},
            {"> link", "@ email", "~ one-time code"},
            {"^ passkey"},
        };
        for (String[] entries : suffixes) {
            LinearLayout row = new LinearLayout(this);
            content.addView(row);
            for (int i = 0; i < entries.length; i++) {
                TextView suffix = label(entries[i], 11);
                row.addView(suffix, new LinearLayout.LayoutParams(0, -2, i == 2 ? 1.4f : 1f));
            }
        }
        content.addView(label("# Account\n#work #cloud\n\nUsername: alex\nPassword!: example\nPIN%: 0123"
            + "\nWebsite>: https://example.com\nEmail@: alex@example.com\nNotes#:\n  First line."
            + "\n\nCode~: {\"secret\":\"JBSWY3DPEHPK3PXP\",\"algorithm\":\"SHA1\",\"digits\":6,\"period\":30,\"epoch\":0}"
            + "\nPasskey^: {\"credential_id\":\"c2lmcmEtZGVtby1jcmVkZW50aWFsLWlkLTAwMDAwMDE=\","
            + "\"relying_party\":\"example.com\",\"user_name\":\"alex\",\"user_handle\":\"c2lmcmEtZGVtby1hbGV4\","
            + "\"private_key\":\"c2lmcmEtZGVtby1wcml2YXRlLWtleS0wMDAwMDAwMDA=\"}", 13));
        show(new AlertDialog.Builder(this).setTitle("Nerd mode").setView(scroll).setPositiveButton("Done", null));
    }

    private void save(JSONObject draft, int filter) throws Exception {
        JSONObject entry = (JSONObject) core("save", draft.toString(), "");
        String site = website(entry);
        if (iconsEnabled() && !site.isEmpty()) iconsWorker.execute(() -> {
            try { if (iconsEnabled()) Core.run(0, "faviconDownload", site, iconDirectory()); }
            catch (Exception ignored) {}
        });
        detail(entry, filter);
    }

    private void trash(int filter, boolean all) {
        ArrayList<EntryRow> items = new ArrayList<>();
        java.util.Map<File, int[]> counts = new java.util.LinkedHashMap<>();
        java.util.List<String> errors = new ArrayList<>();
        page("Trash", () -> entries(filter, all));
        TextView heading = (TextView) toolbar.getChildAt(toolbar.getChildCount() - 1);
        int toolbarStart = toolbar.getChildCount();
        for (File source : all ? localVaults() : new File[]{vault}) {
            long handle = 0;
            try {
                handle = source.equals(vault) ? session : Core.unlock(source.getPath(), multiKey);
                JSONObject contents = (JSONObject) Core.run(handle, "trash");
                JSONArray deleted = contents.getJSONArray("items");
                counts.put(source, new int[]{deleted.length(), contents.getInt("unreadable")});
                for (int i = 0; i < deleted.length(); i++) items.add(new EntryRow(source, deleted.getJSONObject(i)));
            } catch (Exception error) {
                errors.add(title(source) + ": " + error.getMessage());
            } finally { if (handle != session) Core.close(handle); }
        }
        items.sort(Comparator.comparing(row -> row.entry.optString("title"), String.CASE_INSENSITIVE_ORDER));
        boolean unreadable = counts.values().stream().anyMatch(count -> count[1] > 0);
        java.util.Set<EntryRow> selected = new java.util.LinkedHashSet<>();
        Runnable[] render = {null};
        Action navigateBack = back;
        render[0] = () -> {
            toolbar.removeViews(toolbarStart, toolbar.getChildCount() - toolbarStart);
            body.removeAllViews();
            heading.setText(selected.isEmpty() ? "Trash" : selected.size() + " selected");
            back = selected.isEmpty() ? navigateBack : () -> {
                selected.clear();
                render[0].run();
            };
            if (selected.isEmpty()) {
                Button empty = actionButton(toolbar, "Empty Trash", () -> show(new AlertDialog.Builder(this)
                    .setTitle("Empty Trash?")
                    .setMessage(unreadable
                        ? "All items in this Trash will be permanently deleted, including items Sifra couldn’t open."
                        : "All items in this Trash will be permanently deleted.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Empty Trash", (dialog, index) -> emptyTrash(counts, filter, all))), false);
                empty.setLayoutParams(new LinearLayout.LayoutParams(-2, -2));
                empty.setEnabled(errors.isEmpty() && (!items.isEmpty() || unreadable));
                if (empty.isEnabled()) empty.setTextColor(0xffe26b70);
            } else {
                toolbarIcon(android.R.drawable.ic_menu_delete, "Delete selected items permanently", () ->
                    confirm("Delete " + selected.size() + " selected items permanently?", "Delete permanently",
                        () -> purgeTrash(new ArrayList<>(selected), filter, all)));
            }
            for (String error : errors) body.addView(secondary(error));
            if (unreadable) body.addView(secondary("Some Trash items couldn’t be opened. You can remove them with Empty Trash."));
            else if (items.isEmpty() && errors.isEmpty()) body.addView(label("Trash is empty", 16));
            for (EntryRow row : items) {
                String name = row.entry.optString("title");
                if (name.isEmpty()) name = "Untitled";
                String rowTitle = name;
                Runnable toggle = () -> {
                    if (!selected.add(row)) selected.remove(row);
                    render[0].run();
                };
                Button item = actionButton(body, all ? name + "\n" + title(row.source) : name, () -> {
                    if (!selected.isEmpty()) toggle.run();
                    else show(new AlertDialog.Builder(this).setTitle(rowTitle)
                        .setItems(new String[]{"Restore", "Select", "Delete permanently"}, (dialog, index) -> attempt(() -> {
                            if (index == 0) restoreTrash(row, filter, all);
                            else if (index == 1) toggle.run();
                            else confirm("Delete this item permanently?", "Delete permanently",
                                () -> purgeTrash(java.util.Collections.singletonList(row), filter, all));
                        })).setNegativeButton("Cancel", null));
                }, false);
                item.setSelected(selected.contains(row));
                item.setBackground(touchBackground(selected.contains(row) ? surfaceColor : 0, 14));
                item.setOnLongClickListener(view -> { toggle.run(); return true; });
            }
        };
        render[0].run();
    }

    private void emptyTrash(java.util.Map<File, int[]> counts, int filter, boolean all) {
        long active = Core.cloneSession(session);
        if (active == 0) { showError(new IOException("Unlock the vault first.")); return; }
        File selected = vault;
        byte[] key = multiKey == null ? null : multiKey.clone();
        Action reload = () -> trash(filter, all);
        background("Emptying Trash", () -> {
            try {
                for (java.util.Map.Entry<File, int[]> contents : counts.entrySet()) {
                    int[] count = contents.getValue();
                    if (count[0] == 0 && count[1] == 0) continue;
                    long handle = contents.getKey().equals(selected) ? active : Core.unlock(contents.getKey().getPath(), key);
                    try { Core.emptyTrash(handle, count[0], count[1]); }
                    finally { if (handle != active) Core.close(handle); }
                }
            } finally {
                Core.close(active);
                if (key != null) Arrays.fill(key, (byte) 0);
            }
        }, reload, reload, () -> foreground && session != 0 && !isDestroyed());
    }

    private void purgeTrash(java.util.List<EntryRow> rows, int filter, boolean all) {
        long active = Core.cloneSession(session);
        if (active == 0) { showError(new IOException("Unlock the vault first.")); return; }
        File selected = vault;
        byte[] key = multiKey == null ? null : multiKey.clone();
        Action reload = () -> trash(filter, all);
        background("Deleting from Trash", () -> {
            int deleted = 0;
            try {
                for (EntryRow row : rows) {
                    long handle = row.source.equals(selected) ? active : Core.unlock(row.source.getPath(), key);
                    try { Core.run(handle, "purge", row.entry.getString("id")); }
                    finally { if (handle != active) Core.close(handle); }
                    deleted++;
                }
            } catch (Exception error) {
                throw new IOException("Deleted " + deleted + " of " + rows.size() + " items. " + error.getMessage(), error);
            } finally {
                Core.close(active);
                if (key != null) Arrays.fill(key, (byte) 0);
            }
        }, reload, reload, () -> foreground && session != 0 && !isDestroyed());
    }

    private void restoreTrash(EntryRow row, int filter, boolean all) throws Exception {
        CloudStore store = new CloudStore(this, row.source);
        store.requireWritable();
        long handle = row.source.equals(vault) ? session : Core.unlock(row.source.getPath(), multiKey);
        JSONObject result;
        try { result = (JSONObject) Core.run(handle, "restore", row.entry.getString("id")); }
        finally { if (handle != session) Core.close(handle); }
        syncChangedVaults(java.util.Collections.singleton(row.source));
        trash(filter, all);
        if (!result.isNull("warning")) showError(new IOException(result.getString("warning")));
    }

    private void copy(String value) {
        ClipData clip = ClipData.newPlainText("Sifra", value);
        PersistableBundle extras = new PersistableBundle();
        extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
        int seconds = getPreferences(MODE_PRIVATE).getInt("clipboardClearSeconds", 30);
        clipboardTimer.removeCallbacks(clearClipboard);
        copiedValueID = seconds > 0 ? UUID.randomUUID().toString() : null;
        if (copiedValueID != null) {
            extras.putString("com.sifra.vault.clip", copiedValueID);
            clipboardDeadline = android.os.SystemClock.elapsedRealtime() + seconds * 1000L;
            clipboardTimer.postDelayed(clearClipboard, seconds * 1000L);
        }
        clip.getDescription().setExtras(extras);
        getSystemService(ClipboardManager.class).setPrimaryClip(clip);
    }

    @Override public void onWindowFocusChanged(boolean focused) {
        super.onWindowFocusChanged(focused);
        if (focused) clearCopiedValue();
    }

    private void clearCopiedValue() {
        if (copiedValueID == null || !hasWindowFocus() || android.os.SystemClock.elapsedRealtime() < clipboardDeadline) return;
        ClipboardManager clipboard = getSystemService(ClipboardManager.class);
        ClipDescription description = clipboard.getPrimaryClipDescription();
        PersistableBundle extras = description == null ? null : description.getExtras();
        if (extras != null && copiedValueID.equals(extras.getString("com.sifra.vault.clip"))) clipboard.clearPrimaryClip();
        copiedValueID = null;
    }

    private void confirm(String title, String action, Action confirmed) {
        show(new AlertDialog.Builder(this).setTitle(title).setNegativeButton("Cancel", null)
            .setPositiveButton(action, (d, which) -> attempt(confirmed)));
    }

    private void show(AlertDialog.Builder builder) {
        dialog = builder.setCancelable(false).create();
        dialog.show();
    }

    private void attempt(Action action) {
        try {
            action.run();
        } catch (Exception error) {
            showError(error);
        }
    }

    private void showError(Exception error) {
        show(new AlertDialog.Builder(this).setMessage(error.getMessage()).setPositiveButton("OK", null));
    }

    private void page(String title, Action backAction) {
        returnToRecoveryWords = null;
        vaultSettingsScreen = null;
        entrySearch = null;
        entrySearchBox = null;
        refreshVisibleEntries = null;
        ticks.removeCallbacksAndMessages(null);
        swipeTab = -1;
        back = backAction;
        ScrollView scroll = new ScrollView(this) {
            private int dragSpeed;
            private final Runnable scrollDuringDrag = new Runnable() {
                @Override public void run() {
                    if (dragSpeed == 0) return;
                    scrollBy(0, dragSpeed);
                    postOnAnimation(this);
                }
            };

            @Override public boolean dispatchDragEvent(android.view.DragEvent event) {
                if (event.getLocalState() instanceof EditorDrag) {
                    if (event.getAction() == android.view.DragEvent.ACTION_DRAG_LOCATION) {
                        int speed = event.getY() < dp(56) ? -dp(6) :
                            event.getY() > getHeight() - dp(56) ? dp(6) : 0;
                        if (dragSpeed == 0 && speed != 0) postOnAnimation(scrollDuringDrag);
                        if (speed == 0) removeCallbacks(scrollDuringDrag);
                        dragSpeed = speed;
                    } else if (event.getAction() != android.view.DragEvent.ACTION_DRAG_ENTERED) {
                        dragSpeed = 0;
                        removeCallbacks(scrollDuringDrag);
                    }
                }
                return super.dispatchDragEvent(event);
            }

            @Override protected void onDetachedFromWindow() {
                dragSpeed = 0;
                removeCallbacks(scrollDuringDrag);
                super.onDetachedFromWindow();
            }
        };
        activeScroll = scroll;
        canvas = new FrameLayout(this);
        canvas.addView(new View(this) {
            private final Paint paint = new Paint();
            private final Paint scanline = new Paint();

            @Override protected void onSizeChanged(int width, int height, int oldWidth, int oldHeight) {
                super.onSizeChanged(width, height, oldWidth, oldHeight);
                if (width > 0 && height > 0) {
                    paint.setShader(new RadialGradient(width * 0.5f, height * 0.39f, Math.max(width, height) * 0.6f,
                        (accentColor & 0x00ffffff) | 0x26000000, 0x00000000, Shader.TileMode.CLAMP));
                }
                scanline.setColor(0x19000000);
            }

            @Override protected void onDraw(Canvas canvas) {
                canvas.drawColor(backgroundColor);
                canvas.drawRect(0, 0, getWidth(), getHeight(), paint);
                if (crtGlitch) {
                    int spacing = dp(3);
                    for (int y = 0; y < getHeight(); y += spacing) {
                        canvas.drawRect(0, y, getWidth(), y + 1, scanline);
                    }
                }
            }
        });
        screen = column();
        canvas.addView(screen, new FrameLayout.LayoutParams(-1, -1));
        toolbar = new LinearLayout(this);
        toolbar.setGravity(Gravity.CENTER_VERTICAL);
        toolbar.setPadding(dp(backAction == null ? 16 : 4), 0, dp(4), 0);
        toolbar.setMinimumHeight(dp(60));
        screen.addView(toolbar);
        if (backAction != null) toolbarIcon(iconResource("nav_back"), "Back", () -> { if (back != null) back.run(); });
        TextView heading = label(title, 22);
        heading.setTypeface(headingFont);
        heading.setAccessibilityHeading(true);
        heading.setMaxLines(2);
        heading.setEllipsize(TextUtils.TruncateAt.END);
        toolbar.addView(heading, new LinearLayout.LayoutParams(0, -2, 1));
        divider(screen);
        screen.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        scroll.setFillViewport(true);
        body = column();
        body.setPadding(dp(16), dp(12), dp(16), dp(24));
        scroll.addView(body);
        FlowView.present(this, canvas);
    }

    private int iconResource(String name) {
        return getResources().getIdentifier(name, "drawable", getPackageName());
    }

    private android.graphics.drawable.Drawable tintedIcon(int resource) {
        android.graphics.drawable.Drawable icon = getDrawable(resource).mutate();
        icon.setTint(accentColor);
        return icon;
    }

    private LinearLayout.LayoutParams iconSize() {
        return new LinearLayout.LayoutParams(dp(48), dp(48));
    }

    private ImageButton iconButton(int resource, String description, View.OnClickListener action) {
        ImageButton button = new ImageButton(this);
        button.setImageDrawable(tintedIcon(resource));
        button.setBackground(touchBackground(0, 24));
        button.setContentDescription(description);
        button.setTooltipText(description);
        button.setOnClickListener(action);
        return button;
    }

    private void toolbarIcon(int resource, String description, Action action) {
        toolbar.addView(iconButton(resource, description, v -> attempt(action)), iconSize());
    }

    private void toolbarMenu(String[] labels, Action... actions) {
        toolbarMenu(iconResource("nav_more"), "More options", labels, actions);
    }

    private void toolbarMenu(int icon, String name, String[] labels, Action... actions) {
        toolbar.addView(iconButton(icon, name, anchor -> {
            PopupMenu menu = new PopupMenu(this, anchor);
            for (int i = 0; i < labels.length; i++) if (labels[i] != null) menu.getMenu().add(0, i, i, labels[i]);
            menu.setOnMenuItemClickListener(item -> {
                attempt(actions[item.getItemId()]);
                return true;
            });
            menu.show();
        }), iconSize());
    }

    private void floatingAdd(Action action) {
        ImageButton add = iconButton(iconResource("nav_add"), "New entry", v -> attempt(action));
        add.setImageTintList(ColorStateList.valueOf(appearance.onAccent));
        add.setBackground(touchBackground(accentColor, 17));
        add.setElevation(dp(6));
        FrameLayout.LayoutParams placement = new FrameLayout.LayoutParams(dp(56), dp(56), Gravity.BOTTOM | Gravity.END);
        placement.setMargins(dp(16), dp(16), dp(16), dp(16));
        canvas.addView(add, placement);
    }

    private void navigationRow(String text, int resource, Action action) {
        Button item = actionButton(body, text, action, false);
        item.setTextSize(17);
        item.setMinHeight(dp(54));
        item.setCompoundDrawablePadding(dp(12));
        item.setCompoundDrawablesRelativeWithIntrinsicBounds(tintedIcon(resource), null, null, null);
    }

    private TextView secondary(String text) {
        TextView view = label(text, 14);
        view.setTextColor(appearance.dim);
        return view;
    }

    private void divider(LinearLayout parent) {
        View line = new View(this);
        line.setBackgroundColor(0x337f9286);
        parent.addView(line, new LinearLayout.LayoutParams(-1, dp(1)));
    }

    private void addSectionHeading(LinearLayout parent, String title) {
        TextView heading = secondary(title);
        heading.setTypeface(headingFont);
        heading.setAccessibilityHeading(true);
        parent.addView(heading);
    }

    private LinearLayout section(LinearLayout parent, String title) {
        if (!title.isEmpty()) addSectionHeading(parent, title);
        LinearLayout card = column();
        card.setFocusableInTouchMode(false);
        card.setPadding(dp(12), dp(4), dp(12), dp(4));
        card.setBackground(surface(surfaceColor));
        LinearLayout.LayoutParams placement = new LinearLayout.LayoutParams(-1, -2);
        placement.bottomMargin = dp(14);
        parent.addView(card, placement);
        return card;
    }

    private RippleDrawable touchBackground(int color, int radius) {
        GradientDrawable base = surface(color);
        base.setCornerRadius(dp(radius));
        GradientDrawable mask = surface(0xffffffff);
        mask.setCornerRadius(dp(radius));
        return new RippleDrawable(ColorStateList.valueOf((accentColor & 0x00ffffff) | 0x33000000), base, mask);
    }

    private LinearLayout column() {
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        layout.setFocusableInTouchMode(true);
        return layout;
    }

    private LinearLayout row() {
        LinearLayout layout = new LinearLayout(this);
        body.addView(layout);
        return layout;
    }

    private EditText input(String hint, String text, boolean secret) {
        return input(body, hint, text, secret);
    }

    private EditText input(LinearLayout parent, String hint, String text, boolean secret) {
        EditText field = new EditText(this);
        field.setTextColor(textColor);
        field.setHintTextColor(appearance.dim);
        field.setHint(hint);
        field.setInputType(InputType.TYPE_CLASS_TEXT | (secret ?
            InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        field.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setSaveEnabled(false);
        field.setText(text);
        field.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence value, int start, int count, int after) {}
            public void onTextChanged(CharSequence value, int start, int before, int count) { noteActivity(); }
            public void afterTextChanged(Editable value) {}
        });
        field.setPadding(dp(12), dp(12), dp(12), dp(12));
        field.setBackground(surface(surfaceColor));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(-1, -2);
        params.setMargins(0, dp(6), 0, dp(6));
        parent.addView(field, params);
        return field;
    }

    private TextView label(String value, int size) {
        TextView label = new TextView(this);
        label.setText(value);
        label.setTextSize(size);
        label.setTextColor(textColor);
        label.setPadding(0, dp(5), 0, dp(5));
        return label;
    }

    private void button(String text, Action action) { actionButton(body, text, action, false); }
    private void primary(String text, Action action) { actionButton(body, text, action, true); }

    private Button actionButton(LinearLayout parent, String text, Action action, boolean primary) {
        Button button = new Button(this);
        button.setAllCaps(false);
        button.setText(text);
        button.setTextColor(new ColorStateList(new int[][]{{-android.R.attr.state_enabled}, {}},
            new int[]{0xffa0a9a2, primary ? appearance.onAccent : textColor}));
        boolean horizontal = parent.getOrientation() == LinearLayout.HORIZONTAL;
        if (primary) {
            android.graphics.drawable.StateListDrawable states = new android.graphics.drawable.StateListDrawable();
            states.addState(new int[]{-android.R.attr.state_enabled}, surface(surfaceColor));
            states.addState(new int[]{}, touchBackground(accentColor, 10));
            button.setBackground(states);
        } else button.setBackground(touchBackground(0, 10));
        button.setGravity(Gravity.CENTER_VERTICAL | (horizontal || primary ? Gravity.CENTER_HORIZONTAL : Gravity.START));
        button.setPadding(dp(10), dp(6), dp(10), dp(6));
        button.setMinHeight(dp(48));
        button.setMinimumWidth(0);
        button.setMinWidth(0);
        button.setOnClickListener(v -> attempt(action));
        LinearLayout.LayoutParams params = new LinearLayout.LayoutParams(horizontal ? 0 : -1, -2, horizontal ? 1 : 0);
        if (primary) params.setMargins(0, dp(8), horizontal ? dp(4) : 0, dp(8));
        parent.addView(button, params);
        return button;
    }

    private GradientDrawable surface(int color) {
        GradientDrawable background = new GradientDrawable();
        background.setColor(color);
        background.setCornerRadius(dp(10));
        return background;
    }

    private int dp(float value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static String title(File file) {
        String name = file.getName();
        return name.substring(0, name.length() - ".vault".length());
    }
}
