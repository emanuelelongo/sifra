package com.sifra.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ClipData;
import android.content.ClipDescription;
import android.content.ClipboardManager;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.ImageDecoder;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.os.PersistableBundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.google.zxing.BinaryBitmap;
import com.google.zxing.BarcodeFormat;
import com.google.zxing.RGBLuminanceSource;
import com.google.zxing.common.BitMatrix;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import com.google.zxing.qrcode.QRCodeWriter;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class PairingActivity extends Activity {
    private static final int LOAD = 1, SAVE = 2, SCAN = 3;
    private static final int MAX_BYTES = 64 * 1024 * 1024;
    private static final String REQUEST = "sifra:pair:1:", REPLY = "sifra:reply:1:";
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private final android.os.Handler expiry = new android.os.Handler(android.os.Looper.getMainLooper());
    private LinearLayout body;
    private File target;
    private File temporary;
    private File cloudFile;
    private long pair;
    private boolean receiving, busy, recoverRotated;
    private FlowView flow;
    private String payload, qr;
    private boolean showingReply;
    private boolean device;

    private interface Work { String run() throws Exception; }
    private interface Done { void run(String value); }
    private interface Action { void run() throws Exception; }

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        flow = new FlowView(this);
        String name = getIntent().getStringExtra("file");
        if (name == null || !name.endsWith(".vault") || !new File(name).getName().equals(name)) {
            finish();
            return;
        }
        target = new File(new File(getNoBackupFilesDir(), "vaults"), name);
        String downloaded = getIntent().getStringExtra("cloudFile");
        if (downloaded != null && downloaded.matches("cloud-pair-[0-9a-f-]{36}")) cloudFile = new File(getCacheDir(), downloaded);
        receiving = getIntent().getData() != null || cloudFile != null;
        recoverRotated = cloudFile != null && getIntent().getBooleanExtra("recoverRotated", false);
        try { device = Core.deviceMode(); } catch (Exception error) { showError(error); }
        if (receiving) startRequest(); else render();
    }

    private void startRequest() {
        expiry.removeCallbacksAndMessages(null);
        run(() -> {
            releaseRequest();
            File directory = target.getParentFile();
            if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("Could not create the vault folder.");
            temporary = File.createTempFile("pairing-", ".tmp", getCacheDir());
            try (InputStream input = cloudFile == null ? getContentResolver().openInputStream(getIntent().getData())
                    : new java.io.FileInputStream(cloudFile);
                 FileOutputStream output = new FileOutputStream(temporary)) {
                if (input == null) throw new IOException("Could not read the vault file.");
                byte[] buffer = new byte[16384];
                long total = 0;
                for (int n; (n = input.read(buffer)) != -1;) {
                    total += n;
                    if (total > MAX_BYTES) throw new IOException("The vault exceeds 64 MiB.");
                    output.write(buffer, 0, n);
                }
                output.getFD().sync();
            }
            if (!recoverRotated) Core.run(0, "checkImport", temporary.getPath(), directory.getPath());
            pair = Core.beginPairing(temporary.getPath(), getSharedPreferences("security", MODE_PRIVATE).getBoolean("hybridPairing", false));
            return Core.pairingRequest(pair);
        }, request -> {
            qr = request;
            payload = null;
            expiry.postDelayed(this::expireRequest, 120_000);
        });
    }

    private void expireRequest() {
        if (isFinishing() || isDestroyed()) return;
        if (busy) {
            expiry.postDelayed(this::expireRequest, 250);
            return;
        }
        qr = null;
        payload = null;
        worker.execute(this::releaseRequest);
        render();
    }

    private void render() {
        String name = target.getName().substring(0, target.getName().length() - 6);
        body = flow.content(flow.page((receiving ? "Get access to " : "Share access to ") + name,
            busy ? null : this::finish));
        if (busy) {
            body.addView(new android.widget.ProgressBar(this));
            return;
        }

        if (receiving) {
            heading("1. Show pairing request", 18);
            if (qr == null) {
                flow.style(button("Start pairing", this::startRequest), true);
                return;
            }
            if (payload == null) showQR(qr);
            heading("2. Load vault access", 18);
            if (payload == null) sources();
            else unlockForm();
            button("Restart pairing", this::startRequest);
        } else {
            heading("1. Load pairing request", 18);
            if (payload == null) sources();
            heading("2. Share vault access", 18);
            if (qr != null) {
                android.widget.Switch reveal = new android.widget.Switch(this);
                reveal.setText("Show QR code");
                reveal.setChecked(showingReply);
                reveal.setTextColor(flow.text);
                reveal.setMinHeight(dp(48));
                if (showingReply) showQR(qr);
                else {
                    ImageView hidden = new ImageView(this);
                    hidden.setImageResource(android.R.drawable.ic_lock_lock);
                    hidden.setImageTintList(android.content.res.ColorStateList.valueOf(flow.accent));
                    hidden.setScaleType(ImageView.ScaleType.CENTER);
                    hidden.setBackground(flow.surface(0x227f9286));
                    hidden.setContentDescription("QR code hidden");
                    body.addView(hidden, new LinearLayout.LayoutParams(-1, dp(232)));
                }
                body.addView(reveal);
                reveal.setOnCheckedChangeListener((view, checked) -> { showingReply = checked; render(); });
            } else if (payload != null) unlockForm();
            if (payload != null) button("Start over", () -> { payload = null; qr = null; showingReply = false; render(); });
        }
    }

    private void sources() {
        LinearLayout row = new LinearLayout(this);
        body.addView(row);
        sourceButton(row, "Camera", () -> startActivityForResult(new Intent(this, QrScannerActivity.class)
            .putExtra("prefix", receiving ? REPLY : REQUEST), SCAN));
        sourceButton(row, "Local file", () -> startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("image/*"), LOAD));
        sourceButton(row, "Clipboard", () -> {
            ClipboardManager manager = getSystemService(ClipboardManager.class);
            ClipData clip = manager.getPrimaryClip();
            if (clip == null || clip.getItemCount() == 0) throw new IOException("Copy a Sifra pairing QR code first.");
            ClipData.Item item = clip.getItemAt(0);
            if (item.getUri() != null) loadImage(item.getUri());
            else receive(item.getText() == null ? "" : item.getText().toString().trim());
        });
    }

    private void receive(String code) throws IOException {
        if (code.length() > 1800 || !code.startsWith(receiving ? REPLY : REQUEST)) {
            throw new IOException(receiving ? "Choose a vault access QR code." : "Choose a pairing request QR code.");
        }
        if (receiving && qr == null) {
            throw new IOException("The pairing session expired. Start again.");
        }
        payload = code;
        render();
    }

    private void unlockForm() {
        boolean define = receiving && !device && !new File(getNoBackupFilesDir(), "vault-keys").exists();
        android.widget.Switch choice = define && BiometricUnlock.deviceAvailable(this) ? new android.widget.Switch(this) : null;
        if (choice != null) {
            choice.setText("Define master password");
            choice.setMinHeight(dp(48));
            body.addView(choice);
        }
        EditText password = new EditText(this);
        password.setHint("Master password");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        password.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        password.setSaveEnabled(false);
        if (!device) {
            flow.style(password);
            body.addView(password);
        }
        EditText confirmation = define ? new EditText(this) : null;
        if (confirmation != null) {
            confirmation.setHint("Confirm master password");
            confirmation.setInputType(password.getInputType());
            confirmation.setImeOptions(password.getImeOptions());
            confirmation.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            confirmation.setSaveEnabled(false);
            flow.style(confirmation);
            body.addView(confirmation);
        }
        if (choice != null) {
            password.setVisibility(View.GONE);
            confirmation.setVisibility(View.GONE);
            choice.setOnCheckedChangeListener((view, checked) -> {
                password.setText("");
                confirmation.setText("");
                password.setVisibility(checked ? View.VISIBLE : View.GONE);
                confirmation.setVisibility(checked ? View.VISIBLE : View.GONE);
            });
        }
        Button open = button(receiving ? (recoverRotated ? "Recover vault" : "Open vault") : "Create access QR code", () -> {
            String secret = password.getText().toString(), code = payload;
            if (choice != null && !choice.isChecked()) {
                BiometricUnlock.enrollDevice(this, key -> finishPairing("", code, key.clone(), true),
                    message -> showError(new IOException(message)));
                return;
            }
            if (define && (secret.codePointCount(0, secret.length()) < 8 || !secret.contentEquals(confirmation.getText()))) {
                throw new IOException("Enter matching master passwords with at least 8 characters.");
            }
            if (device) {
                BiometricUnlock.unlock(this, true, key -> finishPairing("", code, key.clone(), false),
                    message -> showError(new IOException(message)));
            } else finishPairing(secret, code, null, false);
        });
        flow.style(open, true);
        button("Choose another QR code", () -> { payload = null; render(); });
    }

    private void finishPairing(String secret, String code, byte[] key, boolean initialize) {
            if (receiving) {
                run(() -> {
                    try {
                        if (recoverRotated) {
                            byte[] archive = key != null ? key : android.util.Base64.decode(
                                (String) Core.run(0, "archiveKey", secret), android.util.Base64.DEFAULT);
                            try { CloudStore.recover(new CloudStore(this, target), 0, pair, target, archive, null, code); }
                            finally { java.util.Arrays.fill(archive, (byte) 0); }
                            releaseRequest();
                            return "";
                        }
                        if (target.exists()) throw new IOException("A vault already uses that name.");
                        if (initialize) {
                            Core.run(0, "deviceSetup", java.util.UUID.randomUUID().toString().replace("-", ""), Core.keyText(key));
                        }
                        Core.acceptPairing(pair, temporary.getPath(), code, secret, key);
                        if (!temporary.renameTo(target)) throw new IOException("Could not save the vault. Start pairing again.");
                        releaseRequest();
                        return "";
                    } catch (Exception error) {
                        if (initialize) runOnUiThread(() -> {
                            try { device = Core.deviceMode(); } catch (Exception ignored) {}
                        });
                        throw error;
                    } finally { if (key != null) java.util.Arrays.fill(key, (byte) 0); }
                }, ignored -> { setResult(RESULT_OK, new Intent().putExtra("vault", target.getName())); finish(); });
            } else {
                run(() -> {
                    long session = 0;
                    try {
                        session = key == null ? Core.unlock(target.getPath(), secret, "") : Core.unlock(target.getPath(), key);
                        return (String) Core.run(session, "pairReply", code);
                    } finally {
                        Core.close(session);
                        if (key != null) java.util.Arrays.fill(key, (byte) 0);
                    }
                }, response -> { qr = response; showingReply = false; });
            }
    }

    private void showQR(String code) {
        try {
            ImageView image = new ImageView(this);
            image.setImageBitmap(bitmap(code));
            image.setScaleType(ImageView.ScaleType.FIT_CENTER);
            image.setContentDescription(receiving ? "Pairing request QR code" : "Vault access QR code");
            body.addView(image, new LinearLayout.LayoutParams(-1, dp(232)));
        } catch (Exception error) {
            showError(error);
        }
        LinearLayout shareActions = new LinearLayout(this);
        body.addView(shareActions);
        sourceButton(shareActions, "Copy QR", () -> {
            Uri uri = QrImageProvider.create(this, bitmap(code));
            ClipData clip = ClipData.newUri(getContentResolver(), "Sifra QR code", uri);
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
            getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        });
        sourceButton(shareActions, "Share QR", () -> {
            Uri uri = QrImageProvider.create(this, bitmap(code));
            Intent share = new Intent(Intent.ACTION_SEND).setType("image/png")
                .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
            share.setClipData(ClipData.newRawUri("Sifra QR code", uri));
            startActivity(Intent.createChooser(share, null));
        });
        button("Copy code", () -> {
            ClipData clip = ClipData.newPlainText("Sifra QR code", code);
            PersistableBundle extras = new PersistableBundle();
            extras.putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
            getSystemService(ClipboardManager.class).setPrimaryClip(clip);
        });
        button("Save QR image", () -> startActivityForResult(new Intent(Intent.ACTION_CREATE_DOCUMENT)
            .addCategory(Intent.CATEGORY_OPENABLE).setType("image/png")
            .putExtra(Intent.EXTRA_TITLE, receiving ? "Sifra-pairing-request.png" : "Sifra-vault-access.png"), SAVE));
    }

    static Bitmap bitmap(String code) throws Exception {
        BitMatrix pixels = new QRCodeWriter().encode(code, BarcodeFormat.QR_CODE, 512, 512);
        int[] colors = new int[512 * 512];
        for (int y = 0; y < 512; y++) {
            for (int x = 0; x < 512; x++) colors[y * 512 + x] = pixels.get(x, y) ? Color.BLACK : Color.WHITE;
        }
        return Bitmap.createBitmap(colors, 512, 512, Bitmap.Config.ARGB_8888);
    }

    static String decodeImage(android.content.Context context, Uri uri) throws Exception {
            Bitmap image = ImageDecoder.decodeBitmap(ImageDecoder.createSource(context.getContentResolver(), uri),
                (decoder, info, source) -> {
                    int largest = Math.max(info.getSize().getWidth(), info.getSize().getHeight());
                    decoder.setTargetSampleSize(Math.max(1, (largest - 1) / 2048 + 1));
                    decoder.setAllocator(ImageDecoder.ALLOCATOR_SOFTWARE);
                });
            try { return decodeBitmap(image); }
            finally { image.recycle(); }
    }

    static String decodeDocument(android.content.Context context, Uri uri) throws Exception {
        if (!"application/pdf".equals(context.getContentResolver().getType(uri))) return decodeImage(context, uri);
        File copy = File.createTempFile("recovery-qr-", ".pdf", context.getCacheDir());
        try {
            try (java.io.InputStream input = context.getContentResolver().openInputStream(uri);
                 java.io.FileOutputStream output = new java.io.FileOutputStream(copy)) {
                if (input == null) throw new IOException("Could not read the PDF.");
                byte[] buffer = new byte[8192];
                int size = 0;
                for (int count; (count = input.read(buffer)) != -1; ) {
                    size += count;
                    if (size > 20 * 1024 * 1024) throw new IOException("The QR file is too large.");
                    output.write(buffer, 0, count);
                }
            }
            try (android.os.ParcelFileDescriptor descriptor = android.os.ParcelFileDescriptor.open(copy,
                     android.os.ParcelFileDescriptor.MODE_READ_ONLY);
                 android.graphics.pdf.PdfRenderer pdf = new android.graphics.pdf.PdfRenderer(descriptor)) {
                if (pdf.getPageCount() == 0) throw new IOException("Could not read the PDF.");
                try (android.graphics.pdf.PdfRenderer.Page page = pdf.openPage(0)) {
                    float scale = 1680f / Math.max(page.getWidth(), page.getHeight());
                    Bitmap image = Bitmap.createBitmap(Math.max(1, Math.round(page.getWidth() * scale)),
                        Math.max(1, Math.round(page.getHeight() * scale)), Bitmap.Config.ARGB_8888);
                    try {
                        image.eraseColor(Color.WHITE);
                        page.render(image, null, null, android.graphics.pdf.PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY);
                        return decodeBitmap(image);
                    } finally { image.recycle(); }
                }
            }
        } finally { java.nio.file.Files.deleteIfExists(copy.toPath()); }
    }

    private static String decodeBitmap(Bitmap image) throws Exception {
        int width = image.getWidth(), height = image.getHeight();
        int[] colors = new int[width * height];
        image.getPixels(colors, 0, width, 0, 0, width, height);
        return new QRCodeReader().decode(new BinaryBitmap(
            new HybridBinarizer(new RGBLuminanceSource(width, height, colors)))).getText();
    }

    private void loadImage(Uri uri) {
        run(() -> decodeImage(this, uri), code -> {
            try { receive(code); } catch (IOException error) { showError(error); }
        });
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if (result != RESULT_OK || data == null) return;
        if (request == SCAN) {
            String code = data.getStringExtra("code");
            if (code != null) {
                try { receive(code); } catch (IOException error) { showError(error); }
            }
            return;
        }
        Uri uri = data.getData();
        if (uri == null) return;
        if (request == LOAD) loadImage(uri);
        if (request == SAVE && qr != null) {
            String code = qr;
            run(() -> {
                try (OutputStream output = getContentResolver().openOutputStream(uri, "wt")) {
                    if (output == null || !bitmap(code).compress(Bitmap.CompressFormat.PNG, 100, output)) {
                        throw new IOException("Could not save the QR image.");
                    }
                }
                return "";
            }, ignored -> {});
        }
    }

    @Override public void onBackPressed() {
        if (!busy) super.onBackPressed();
    }

    private void run(Work operation, Done complete) {
        busy = true;
        render();
        worker.execute(() -> {
            String result = null;
            Exception failure = null;
            try { result = operation.run(); } catch (Exception error) { failure = error; }
            String value = result;
            Exception error = failure;
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                busy = false;
                if (error == null) complete.run(value);
                if (isFinishing()) return;
                render();
                if (error != null) showError(error);
            });
        });
    }

    private void releaseRequest() {
        Core.pairFree(pair);
        pair = 0;
        if (temporary != null) temporary.delete();
        temporary = null;
    }

    @Override protected void onDestroy() {
        expiry.removeCallbacksAndMessages(null);
        worker.execute(() -> {
            releaseRequest();
            if (recoverRotated && cloudFile != null) cloudFile.delete();
        });
        worker.shutdown();
        super.onDestroy();
    }

    private void showError(Exception error) {
        String message = error.getMessage();
        new AlertDialog.Builder(this).setCancelable(false).setMessage(message == null ? "Could not read the QR code." : message)
            .setPositiveButton("OK", null).show();
    }

    private void heading(String text, int size) {
        TextView view = new TextView(this);
        view.setText(text);
        view.setTextSize(size);
        view.setTextColor(flow.text);
        view.setTypeface(FlowView.typeface(this, true));
        view.setPadding(0, dp(10), 0, dp(8));
        view.setAccessibilityHeading(true);
        body.addView(view);
    }

    private Button button(String text, Action action) {
        Button button = actionButton(text, action);
        body.addView(button);
        return button;
    }

    private void sourceButton(LinearLayout row, String text, Action action) {
        row.addView(actionButton(text, action), new LinearLayout.LayoutParams(0, -2, 1));
    }

    private Button actionButton(String text, Action action) {
        Button button = new Button(this);
        button.setText(text);
        flow.style(button, false);
        button.setOnClickListener(v -> {
            try { action.run(); } catch (Exception error) { showError(error); }
        });
        return button;
    }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }
}
