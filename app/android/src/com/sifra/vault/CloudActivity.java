package com.sifra.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.IOException;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

public final class CloudActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout body;
    private FlowView flow;
    private File directory, vault;
    private CloudStore store;
    private boolean restore, busy;
    private boolean device;
    private JSONObject pending;
    private JSONObject pairConnection;
    private File pairTemporary, pairTarget;
    private static final int PAIR = 21;
    private static final int SCAN_WORDS = 23, LOAD_WORDS = 24;
    private EditText wordsInputTarget;
    private final HashMap<String, JSONObject> dropboxFolders = new HashMap<>();
    private final HashSet<String> expandedFolders = new HashSet<>();
    private String selectedFolder = "";
    private ScrollView folderScroll;

    private interface Action { void run() throws Exception; }
    private interface Work { JSONObject run() throws Exception; }
    private interface Done { void use(JSONObject result) throws Exception; }
    private interface Authorized { void run(String secret, boolean key) throws Exception; }

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        flow = new FlowView(this);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        try {
            Core.run(0, "configure", new File(getNoBackupFilesDir(), "vault-keys").getPath());
            device = Core.deviceMode();
        } catch (Exception error) { report(error); return; }
        directory = new File(getNoBackupFilesDir(), "vaults");
        String name = getIntent().getStringExtra("file");
        restore = name == null;
        try {
            String saved = getIntent().getStringExtra("pending");
            if (saved != null) pending = new JSONObject(saved);
        } catch (Exception error) { report(error); return; }
        if (!restore) {
            if (!new File(name).getName().equals(name) || !name.endsWith(".vault")) { finish(); return; }
            vault = new File(directory, name);
            store = new CloudStore(this, vault);
        }
        String provider = getIntent().getStringExtra("provider");
        if (restore && pending == null && "dropbox".equals(provider)) dropboxAccess();
        else if (restore && pending == null && "s3".equals(provider)) s3(false);
        else home();
    }

    @Override protected void onDestroy() { worker.shutdown(); super.onDestroy(); }
    @Override public void onBackPressed() { if (!busy) super.onBackPressed(); }

    private void home() {
        page(restore ? "Restore from cloud" : "Storage & sync");
        if (pending != null) {
            JSONObject location = pending.optJSONObject("location");
            if ("dropbox".equals(location.optString("provider"))) {
                button("Connect to Dropbox", () -> catalog(new JSONObject().put("provider", "dropbox")
                    .put("remote_name", location.getString("filename")).put("dropbox_folder", location.opt("dropbox_folder")), new JSONObject()));
            } else if ("icloud".equals(location.optString("provider"))) {
                label("Restore this iCloud vault in Sifra on an Apple device.", 16);
            } else {
                button("Connect to S3", () -> s3(true));
            }
            return;
        }
        if (store != null && store.connected()) {
            try {
                JSONObject state = store.read();
                JSONObject config = state.getJSONObject("config");
                label(config.optString("provider").equals("s3") ? "S3-compatible storage" : "Dropbox", 18);
                String folder = config.optString("dropbox_folder", "");
                label((folder.isEmpty() ? "" : folder + "/") + config.optString("remote_name"), 16);
                if ("dropbox".equals(config.optString("provider")) && !folder.isEmpty()) {
                    button("Manage sharing in Dropbox", () -> {
                        Uri.Builder link = new Uri.Builder().scheme("https").authority("www.dropbox.com").appendPath("home");
                        for (String segment : folder.split("/")) if (!segment.isEmpty()) link.appendPath(segment);
                        startActivity(new Intent(Intent.ACTION_VIEW, link.build()));
                    });
                }
                if (state.optLong("lastSync") > 0) label("Last sync: " +
                    java.text.DateFormat.getDateTimeInstance().format(new java.util.Date(state.optLong("lastSync"))), 14);
                EditText password = device ? null : field("Master password", "", true);
                button("Sync now", () -> authorize(password, (secret, key) -> {
                    run("Syncing", () -> {
                        synchronized (CloudStore.class) {
                            JSONObject syncRequest = store.read().put("path", vault.getPath())
                                .put("baseline", store.baseline().getPath()).put(key ? "deviceKey" : "password", secret);
                            JSONObject result = Core.cloud("sync", syncRequest, null);
                            store.saveSyncState(result);
                            return result;
                        }
                    }, result -> { setResult(RESULT_OK); finish(); }, this::home);
                }));
                button("Disconnect", () -> new AlertDialog.Builder(this).setCancelable(false).setTitle("Disconnect cloud storage?")
                    .setMessage("Both copies of the vault are kept.")
                    .setNegativeButton("Cancel", null)
                    .setPositiveButton("Disconnect", (d, which) -> disconnect()).show());
                return;
            } catch (Exception error) {
                button("Disconnect", this::disconnect);
                report(error);
                return;
            }
        }
        button("Dropbox", this::dropboxAccess);
        button("S3-compatible storage", () -> s3(false));
    }

    private void dropboxAccess() {
        page("Dropbox");
        label("Dropbox access*", 16);
        android.widget.Spinner access = dropdown(new String[]{"App folder", "Full Dropbox"});
        textButton(restore ? "↓  List vaults" : "Continue", () -> {
            JSONObject draft = dropboxDraft();
            if (access.getSelectedItemPosition() == 1) draft.put("dropbox_folder", "");
            catalog(draft, new JSONObject());
        });
        label("* App folder limits Sifra’s access to its own Dropbox folder. Full Dropbox grants access to your entire Dropbox so you can choose where to sync the vault, including a shared folder.", 16);
        button("Back", this::home);
    }

    private JSONObject dropboxDraft() throws Exception {
        return new JSONObject().put("provider", "dropbox")
            .put("remote_name", restore ? "sifra.vault" : vault.getName());
    }

    private void disconnect() {
        run("Disconnecting", () -> { CloudStore.disconnect(store); return new JSONObject(); },
            result -> home(), this::home);
    }

    private void authorize(EditText field, Authorized action) throws Exception {
        if (device) BiometricUnlock.unlock(this, true, key -> action.run(Core.keyText(key), true),
            message -> report(new IOException(message)));
        else action.run(value(field), false);
    }

    private void s3(boolean custom) {
        page("S3-compatible storage");
        if (pending == null) {
            label("Provider", 16);
            android.widget.Spinner provider = dropdown(new String[]{"AWS", "Custom"});
            provider.setSelection(custom ? 1 : 0);
            provider.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
                @Override public void onItemSelected(android.widget.AdapterView<?> list, View row, int position, long id) {
                    if ((position == 1) != custom) s3(position == 1);
                }
                @Override public void onNothingSelected(android.widget.AdapterView<?> list) {}
            });
        }
        JSONObject saved = pending == null ? new JSONObject() : pending.optJSONObject("location");
        EditText endpoint = custom ? field("HTTPS endpoint", saved.optString("endpoint"), false) : null;
        String[] regions = {"us-east-1", "us-east-2", "us-west-1", "us-west-2", "ca-central-1", "ca-west-1",
            "eu-west-1", "eu-west-2", "eu-west-3", "eu-central-1", "eu-central-2", "eu-north-1", "eu-south-1", "eu-south-2",
            "ap-east-1", "ap-south-1", "ap-south-2", "ap-northeast-1", "ap-northeast-2", "ap-northeast-3",
            "ap-southeast-1", "ap-southeast-2", "ap-southeast-3", "ap-southeast-4", "ap-southeast-5",
            "ap-southeast-7", "me-south-1", "me-central-1", "af-south-1", "sa-east-1", "il-central-1", "mx-central-1"};
        EditText customRegion = custom ? field("Region", saved.optString("region", "us-east-1"), false) : null;
        android.widget.Spinner regionPicker = new android.widget.Spinner(this);
        if (!custom) {
            regionPicker.setContentDescription("Region");
            regionPicker.setAdapter(new android.widget.ArrayAdapter<>(this,
                android.R.layout.simple_spinner_dropdown_item, regions));
            body.addView(regionPicker);
        }
        EditText bucket = field("Bucket", saved.optString("bucket"), false);
        String object = saved.optString("key");
        String prefix = object.contains("/") ? object.substring(0, object.lastIndexOf('/')) : "";
        EditText key = field(restore ? "Folder (prefix)" : "Object key", restore ? prefix : vault.getName(), false);
        EditText access = field("Access key ID", "", false);
        EditText secret = field("Secret access key", "", true);
        CheckBox pathStyle = new CheckBox(this);
        pathStyle.setText("Use path-style addressing");
        pathStyle.setChecked(saved.optBoolean("path_style", custom));
        if (custom) body.addView(pathStyle);
        textButton(restore ? "↓  List vaults" : "Continue", () -> {
            String region = custom ? value(customRegion).trim() : (String) regionPicker.getSelectedItem();
            String server = custom ? value(endpoint).trim() : "https://s3." + region + ".amazonaws.com";
            if (server.isEmpty() || region.isEmpty() || value(bucket).trim().isEmpty()) throw new IOException("Enter the endpoint, region and bucket.");
            JSONObject s3 = new JSONObject().put("endpoint", server).put("region", region).put("bucket", value(bucket).trim())
                .put("key", value(key).trim()).put("path_style", pathStyle.isChecked());
            JSONObject config = new JSONObject().put("provider", "s3").put("s3", s3)
                .put("remote_name", restore ? "sifra.vault" : vault.getName());
            JSONObject keys = new JSONObject().put("access_key", value(access)).put("secret_key", value(secret));
            catalog(config, keys);
        });
    }

    private void catalog(JSONObject config, JSONObject keys) throws Exception {
        loadCatalog(new JSONObject().put("config", config).put("keys", keys).put("restore", restore), this::home);
    }

    private void loadCatalog(JSONObject request, Action back) {
        run("Connecting", () -> Core.cloud("catalog", request, this::browser), result -> {
            JSONObject catalogConfig = result.getJSONObject("catalog");
            if (pending == null && !catalogConfig.isNull("dropbox_folder")) {
                dropboxFolders.clear();
                expandedFolders.clear();
                selectedFolder = "";
                dropboxFolders.put("", result);
                expandedFolders.add("");
                folderScroll = null;
                chooseDropboxFolder();
            } else useCatalog(result);
        }, back);
    }

    private void useCatalog(JSONObject result) throws Exception {
        JSONArray files = result.getJSONArray("files");
        if (restore) choose(result, files);
        else connectForm(result);
    }

    private void chooseDropboxFolder() throws Exception {
        int scrollY = folderScroll == null ? 0 : folderScroll.getScrollY();
        LinearLayout screen = flow.page("Choose Dropbox folder", busy ? null : () -> {
            dropboxFolders.clear();
            expandedFolders.clear();
            folderScroll = null;
            dropboxAccess();
        });
        LinearLayout panel = new LinearLayout(this);
        panel.setOrientation(LinearLayout.VERTICAL);
        panel.setPadding(dp(16), dp(12), dp(16), dp(12));
        screen.addView(panel, new LinearLayout.LayoutParams(-1, 0, 1));
        FlowView.present(this, screen);
        body = panel;
        label(selectedFolder.isEmpty() ? "/" : selectedFolder, 16);
        if (busy) panel.addView(new android.widget.ProgressBar(this), new LinearLayout.LayoutParams(dp(24), dp(24)));
        ScrollView scroll = new ScrollView(this);
        folderScroll = scroll;
        panel.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1));
        body = new LinearLayout(this);
        body.setOrientation(LinearLayout.VERTICAL);
        scroll.addView(body);
        folderRow("", "Dropbox", 0);
        body = panel;
        JSONObject selected = dropboxFolders.get(selectedFolder);
        Button use = textButton("✓  Use this folder", () -> useCatalog(selected));
        flow.style(use, true);
        use.setEnabled(selected != null && !busy);
        scroll.post(() -> scroll.scrollTo(0, scrollY));
    }

    private void folderRow(String path, String name, int depth) throws Exception {
        LinearLayout row = new LinearLayout(this);
        row.setPadding(dp(Math.min(depth, 7) * 15), 0, 0, 0);
        body.addView(row);
        JSONObject catalog = dropboxFolders.get(path);
        JSONArray children = catalog == null ? null : catalog.getJSONArray("folders");
        boolean expanded = expandedFolders.contains(path);
        Button disclose = borderless(expanded ? "▾" : "▸", () -> {
            if (expanded) {
                expandedFolders.remove(path);
                if (selectedFolder.startsWith(path + "/")) selectedFolder = path;
                chooseDropboxFolder();
            } else if (catalog != null) {
                expandedFolders.add(path);
                chooseDropboxFolder();
            } else browseDropboxFolder(path);
        });
        disclose.setContentDescription((expanded ? "Collapse " : "Expand ") + name);
        disclose.setEnabled(!busy);
        if (children != null && children.length() == 0) disclose.setVisibility(View.INVISIBLE);
        row.addView(disclose, new LinearLayout.LayoutParams(dp(48), dp(48)));
        Button folder = borderless((path.equals(selectedFolder) ? "✓  " : "") + "📁  " + name, () -> browseDropboxFolder(path));
        folder.setGravity(android.view.Gravity.CENTER_VERTICAL | android.view.Gravity.START);
        folder.setSelected(path.equals(selectedFolder));
        folder.setEnabled(!busy);
        row.addView(folder, new LinearLayout.LayoutParams(0, -2, 1));
        if (expanded && children != null) for (int i = 0; i < children.length(); i++) {
            JSONObject child = children.getJSONObject(i);
            String id = child.getString("id");
            String prefix = path + "/";
            if (id.startsWith(prefix) && id.length() > prefix.length() && id.indexOf('/', prefix.length()) == -1) {
                folderRow(id, child.getString("name"), depth + 1);
            }
        }
    }

    private void browseDropboxFolder(String path) throws Exception {
        selectedFolder = path;
        if (dropboxFolders.containsKey(path)) {
            expandedFolders.add(path);
            chooseDropboxFolder();
            return;
        }
        JSONObject root = dropboxFolders.get("");
        JSONObject config = new JSONObject(root.getJSONObject("catalog").toString()).put("dropbox_folder", path);
        JSONObject request = new JSONObject().put("config", config).put("restore", restore)
            .put("credentials", root.getString("credentials"));
        run(null, () -> Core.cloud("catalog", request, this::browser), result -> {
            dropboxFolders.put(path, result);
            expandedFolders.add(path);
            chooseDropboxFolder();
        }, this::chooseDropboxFolder);
        chooseDropboxFolder();
    }

    private boolean browser(String link) {
        runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            try { startActivity(new Intent(Intent.ACTION_VIEW, Uri.parse(link))); }
            catch (Exception error) { report(error); }
        });
        return true;
    }

    private void connectForm(JSONObject catalog) {
        page("Connect vault");
        EditText password = device ? null : field("Master password", "", true);
        primary("Connect & sync", () -> authorize(password, (secret, key) -> {
            JSONObject request = new JSONObject(catalog.toString()).put(key ? "deviceKey" : "password", secret)
                .put("path", vault.getPath()).put("baseline", store.baseline().getPath());
            run("Connecting vault", () -> {
                store.prepare();
                JSONObject result = Core.cloud("connect", request, null);
                store.save(result);
                return result;
            }, result -> { setResult(RESULT_OK); finish(); }, () -> connectForm(catalog));
        }));
    }

    private void choose(JSONObject catalog, JSONArray files) throws Exception {
        page("Open vault");
        if (!dropboxFolders.isEmpty()) button("Back to Dropbox folders", this::chooseDropboxFolder);
        if (files.length() == 0) { label("No vaults found", 16); return; }
        ArrayList<JSONObject> selected = new ArrayList<>();
        Button download = new Button(this);
        download.setText("Download");
        flow.style(download, true);
        download.setEnabled(false);
        int visible = 0;
        for (int i = 0; i < files.length(); i++) {
            JSONObject file = files.getJSONObject(i);
            if (pending != null) {
                JSONObject location = pending.getJSONObject("location");
                boolean match = "dropbox".equals(location.getString("provider"))
                    ? location.getString("filename").equalsIgnoreCase(file.getString("name"))
                    : location.getString("key").equals(file.getString("id"));
                if (!match) continue;
            }
            visible++;
            CheckBox row = new CheckBox(this);
            row.setText(file.getString("name"));
            row.setTextColor(flow.text);
            row.setMinHeight(dp(48));
            row.setButtonTintList(android.content.res.ColorStateList.valueOf(flow.accent));
            row.setOnCheckedChangeListener((view, checked) -> {
                if (checked) selected.add(file); else selected.remove(file);
                download.setEnabled(!selected.isEmpty());
            });
            body.addView(row);
        }
        if (visible == 0) label("The saved cloud vault was not found", 16);
        else body.addView(download);
        download.setOnClickListener(v -> restoreForm(catalog, new ArrayList<>(selected)));
    }

    private void restoreForm(JSONObject catalog, ArrayList<JSONObject> selected) {
        page(selected.size() == 1 ? "Open vault" : "Restore " + selected.size() + " vaults");
        if (selected.size() > 1) label("Restore vaults with different Recovery Words individually.", 14);
        EditText words = field("Recovery Words", "", true);
        offerWordsQR(words);
        boolean initial = !device && !new File(getNoBackupFilesDir(), "vault-keys").exists();
        boolean canChooseDevice = initial && BiometricUnlock.deviceAvailable(this);
        android.widget.Switch define = canChooseDevice ? new android.widget.Switch(this) : null;
        if (define != null) {
            define.setText("Define master password");
            define.setMinHeight(dp(48));
            body.addView(define);
        }
        EditText password = device ? null : field("Master password", "", true);
        EditText confirm = initial ? field("Confirm master password", "", true) : null;
        if (define != null) {
            password.setVisibility(View.GONE);
            confirm.setVisibility(View.GONE);
            define.setOnCheckedChangeListener((view, checked) -> {
                password.setText("");
                confirm.setText("");
                password.setVisibility(checked ? View.VISIBLE : View.GONE);
                confirm.setVisibility(checked ? View.VISIBLE : View.GONE);
            });
        }
        primary(selected.size() == 1 ? "Open vault" : "Restore vaults", () -> {
            String recovery = value(words).trim();
            if (recovery.isEmpty()) throw new IOException("Enter the Recovery Words.");
            if (define != null && !define.isChecked()) {
                BiometricUnlock.enrollDevice(this, key -> startRestore(catalog, selected, Core.keyText(key), recovery, true, true),
                    message -> report(new IOException(message)));
                return;
            }
            authorize(password, (secret, key) -> {
                if (initial && (secret.codePointCount(0, secret.length()) < 8 || !secret.equals(value(confirm)))) {
                    throw new IOException("Enter matching master passwords with at least 8 characters.");
                }
                startRestore(catalog, selected, secret, recovery, key, false);
            });
        });
        if (selected.size() == 1) button("Get access from another device", () -> pairCloud(catalog, selected.get(0)));
    }

    private void startRestore(JSONObject catalog, ArrayList<JSONObject> selected, String secret, String words, boolean key, boolean initialize) {
        run("Restoring vaults", () -> restoreVaults(catalog, selected, secret, words, key, initialize), result -> {
            setResult(RESULT_OK);
            page("Restore complete");
            label(result.getString("message"), 16);
            button("Done", this::finish);
        }, () -> {
            device = Core.deviceMode();
            restoreForm(catalog, selected);
        });
    }

    private void pairCloud(JSONObject catalog, JSONObject file) {
        run("Downloading vault", () -> {
            File requested = restoreTarget(file);
            if (requested.exists()) throw new IOException("A local vault already uses that name.");
            File temporary = new File(getCacheDir(), "cloud-pair-" + UUID.randomUUID());
            try {
                JSONObject connection = download(catalog, file, temporary);
                pairTarget = requested;
                pairTemporary = temporary;
                return connection;
            } catch (Exception error) { Files.deleteIfExists(temporary.toPath()); throw error; }
        }, connection -> {
            pairConnection = connection;
            startActivityForResult(new Intent(this, PairingActivity.class).putExtra("file", pairTarget.getName())
                .putExtra("cloudFile", pairTemporary.getName()), PAIR);
        }, () -> restoreForm(catalog, new ArrayList<>(java.util.Collections.singletonList(file))));
    }

    @Override protected void onActivityResult(int request, int result, Intent data) {
        super.onActivityResult(request, result, data);
        if ((request == SCAN_WORDS || request == LOAD_WORDS) && result == RESULT_OK && data != null) {
            attempt(() -> acceptWords(request == SCAN_WORDS ? data.getStringExtra("code") :
                PairingActivity.decodeDocument(this, data.getData())));
            return;
        }
        if (request != PAIR || pairTemporary == null) return;
        File temporary = pairTemporary, target = pairTarget;
        JSONObject connection = pairConnection;
        pairTemporary = null; pairTarget = null; pairConnection = null;
        run("Finishing restore", () -> {
            try {
                if (result == RESULT_OK) linkRestored(target, connection);
                return new JSONObject();
            } finally { Files.deleteIfExists(temporary.toPath()); }
        }, ignored -> {
            if (result == RESULT_OK) { setResult(RESULT_OK); finish(); }
            else home();
        }, this::home);
    }

    private void offerWordsQR(EditText field) {
        wordsInputTarget = field;
        button("Load Recovery Words QR", () -> new AlertDialog.Builder(this).setCancelable(false).setTitle("Load Recovery Words QR")
            .setItems(new String[]{"Camera", "Local file"}, (dialog, option) -> {
                if (option == 0) startActivityForResult(new Intent(this, QrScannerActivity.class)
                    .putExtra("prefix", "sifra:recovery:1:"), SCAN_WORDS);
                else startActivityForResult(new Intent(Intent.ACTION_OPEN_DOCUMENT)
                    .addCategory(Intent.CATEGORY_OPENABLE).setType("*/*")
                    .putExtra(Intent.EXTRA_MIME_TYPES, new String[]{"image/*", "application/pdf"}), LOAD_WORDS);
            }).setNegativeButton("Cancel", null).show());
    }

    private void acceptWords(String payload) throws Exception {
        String prefix = "sifra:recovery:1:";
        if (wordsInputTarget == null || payload == null || payload.length() > 256 ||
            !Boolean.TRUE.equals(Core.run(0, "validRecoveryQR", payload))) {
            throw new IOException("Invalid Sifra Recovery Words QR code.");
        }
        wordsInputTarget.setText(payload.substring(prefix.length()));
    }

    private void writeWordsPdf(Uri uri, String words, String location) throws Exception {
        try (java.io.OutputStream output = getContentResolver().openOutputStream(uri, "wt")) {
            if (output == null) throw new IOException("Could not save the PDF.");
            RecoveryWordsPdf.write(output, words, "Initial vault  " + vault.getName(), location);
        }
    }

    private File restoreTarget(JSONObject file) throws Exception {
        String name = pending == null ? file.getString("name") : pending.getJSONObject("vault").getString("filename");
        if (!name.equals(new File(name).getName()) || name.startsWith(".") || !name.endsWith(".vault")) {
            throw new IOException("Invalid vault filename.");
        }
        return new File(directory, name);
    }

    private JSONObject download(JSONObject catalog, JSONObject file, File temporary) throws Exception {
        JSONObject request = new JSONObject().put("config", catalog.getJSONObject("catalog"))
            .put("credentials", catalog.getString("credentials")).put("name", file.getString("name")).put("id", file.getString("id"))
            .put("destination", temporary.getPath());
        JSONObject connection = Core.cloud("download", request, null);
        Files.createDirectories(directory.toPath());
        Core.run(0, "checkImport", temporary.getPath(), directory.getPath());
        if (pending != null && !pending.getJSONObject("vault").getString("id").equals(Core.run(0, "vaultInfo", temporary.getPath()))) {
            throw new IOException("The cloud vault no longer matches this backup.");
        }
        return connection;
    }

    private void linkRestored(File file, JSONObject connection) throws Exception {
        CloudStore link = new CloudStore(this, file);
        link.prepare();
        Files.copy(file.toPath(), link.baseline().toPath(), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
        link.save(connection);
        if (pending != null) CloudStore.complete(this, pending.getJSONObject("vault").getString("id"));
    }

    private JSONObject restoreVaults(JSONObject catalog, ArrayList<JSONObject> files, String password, String words,
                                     boolean deviceKey, boolean initialize) throws Exception {
        Files.createDirectories(directory.toPath());
        int count = 0;
        String failure = "";
        for (JSONObject file : files) {
            File temporary = new File(getCacheDir(), "cloud-" + UUID.randomUUID());
            File installed = null;
            boolean linked = false;
            try {
                File requested = restoreTarget(file);
                if (requested.exists()) throw new IOException("A local vault already uses that name.");
                JSONObject connection = download(catalog, file, temporary);
                if (initialize && count == 0) {
                    Core.run(0, "verifyWords", temporary.getPath(), words);
                    Core.run(0, "deviceSetup", UUID.randomUUID().toString().replace("-", ""), password);
                }
                long session;
                if (deviceKey) {
                    byte[] key = android.util.Base64.decode(password, android.util.Base64.DEFAULT);
                    try { session = Core.unlock(temporary.getPath(), key, words); }
                    finally { java.util.Arrays.fill(key, (byte) 0); }
                } else session = Core.unlock(temporary.getPath(), password, words);
                Core.close(session);
                Files.move(temporary.toPath(), requested.toPath());
                installed = requested;
                linkRestored(requested, connection);
                linked = true;
                count++;
            } catch (Exception error) {
                failure = error.getMessage();
                break;
            } finally {
                Files.deleteIfExists(temporary.toPath());
                if (installed != null && !linked) Files.deleteIfExists(installed.toPath());
            }
        }
        if (count == 0) throw new IOException(failure);
        return new JSONObject().put("message", "Restored " + count + " of " + files.size() + " vaults. " + failure);
    }

    private void run(String title, Work operation, Done done, Action retry) {
        busy = true;
        if (title != null) {
            page(title);
            body.addView(new android.widget.ProgressBar(this));
        }
        worker.execute(() -> {
            JSONObject data = null;
            Exception failure = null;
            try { data = operation.run(); } catch (Exception error) { failure = error; }
            JSONObject value = data;
            Exception error = failure;
            runOnUiThread(() -> {
                if (isDestroyed() || isFinishing()) return;
                busy = false;
                if (error == null) attempt(() -> done.use(value));
                else { attempt(retry); report(error); }
            });
        });
    }

    private void page(String title) {
        body = flow.content(flow.page(title, busy ? null : this::finish));
    }

    private void label(String text, int size) {
        TextView label = new TextView(this);
        label.setText(text);
        label.setTextSize(size);
        label.setTextColor(flow.text);
        label.setPadding(0, dp(6), 0, dp(6));
        body.addView(label);
    }

    private EditText field(String name, String content, boolean secret) {
        EditText field = new EditText(this);
        field.setHint(name);
        field.setText(content);
        field.setInputType(InputType.TYPE_CLASS_TEXT | (secret ? InputType.TYPE_TEXT_VARIATION_PASSWORD : InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS));
        field.setSaveEnabled(false);
        field.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        field.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        flow.style(field);
        body.addView(field);
        return field;
    }

    private static String value(EditText input) { return input.getText().toString(); }

    private int dp(int value) { return Math.round(value * getResources().getDisplayMetrics().density); }

    private android.widget.Spinner dropdown(String[] options) {
        android.widget.Spinner list = new android.widget.Spinner(this);
        android.widget.ArrayAdapter<String> adapter = new android.widget.ArrayAdapter<>(this,
            android.R.layout.simple_spinner_item, options);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        list.setAdapter(adapter);
        list.setMinimumHeight(dp(48));
        body.addView(list);
        return list;
    }

    private Button borderless(String text, Action action) {
        Button button = new Button(this, null, android.R.attr.borderlessButtonStyle);
        button.setText(text);
        flow.style(button, false);
        button.setOnClickListener(v -> attempt(action));
        return button;
    }

    private Button textButton(String text, Action action) {
        Button button = borderless(text, action);
        body.addView(button);
        return button;
    }

    private void button(String text, Action action) {
        textButton(text, action);
    }

    private void primary(String text, Action action) {
        Button button = textButton(text, action);
        flow.style(button, true);
    }

    private void attempt(Action action) {
        try { action.run(); } catch (Exception error) { report(error); }
    }

    private void report(Exception error) {
        new AlertDialog.Builder(this).setCancelable(false).setMessage(error.getMessage() == null ? "The operation failed." : error.getMessage())
            .setPositiveButton("OK", null).show();
    }
}
