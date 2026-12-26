package com.sifra.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.service.autofill.Dataset;
import android.text.Editable;
import android.text.InputType;
import android.text.TextWatcher;
import android.view.View;
import android.view.WindowManager;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillManager;
import android.view.autofill.AutofillValue;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.RemoteViews;
import android.widget.TextView;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;

@SuppressWarnings("deprecation")
public final class AutofillActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout body;
    private FlowView flow;
    private String target, domain, appIdentity;
    private AutofillId passwordId, usernameId;
    private CancellationSignal prompt;
    private volatile boolean foreground;
    private boolean oneTimeCode;
    private SifraAutofillService.PendingSave save;
    private Runnable clearSaveKey;

    interface Open { long use(File file) throws Exception; }

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        flow = new FlowView(this);
        target = getIntent().getStringExtra("target");
        domain = getIntent().getStringExtra("domain");
        appIdentity = getIntent().getStringExtra("appIdentity");
        oneTimeCode = getIntent().getBooleanExtra("code", false);
        passwordId = getIntent().getParcelableExtra("passwordId");
        usernameId = getIntent().getParcelableExtra("usernameId");
        if (SifraAutofillService.SAVE_PASSWORD.equals(getIntent().getAction())) {
            save = SifraAutofillService.takeSave(getIntent().getIntExtra("saveRequest", -1));
            if (save == null) { finish(); return; }
            target = save.app;
            domain = save.domain;
        } else if (target == null || passwordId == null) { finish(); return; }
        credentials();
    }

    @Override protected void onStart() { super.onStart(); foreground = true; }
    @Override protected void onStop() {
        foreground = false;
        if (prompt != null) prompt.cancel();
        save = null;
        if (clearSaveKey != null) { worker.execute(clearSaveKey); clearSaveKey = null; }
        if (body != null) body.removeAllViews();
        finish();
        super.onStop();
    }
    @Override protected void onDestroy() { worker.shutdown(); super.onDestroy(); }

    private void page(String title) {
        body = flow.content(flow.page(title, this::finish));
        TextView site = new TextView(this);
        site.setText(domain == null ? target : domain + "\n" + target);
        site.setTextColor(flow.text);
        body.addView(site);
    }

    private void credentials() {
        page(save == null ? "Unlock Sifra" : "Unlock Sifra to save password");
        boolean device;
        try {
            Core.run(0, "configure", new File(getNoBackupFilesDir(), "vault-keys").getPath());
            device = Core.deviceMode();
        } catch (Exception error) {
            this.error(error.getMessage());
            return;
        }
        EditText password = new EditText(this);
        password.setHint("Master password");
        password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
        password.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        password.setSaveEnabled(false);
        if (!device) {
            body.addView(password);
            button(body, "Unlock", () -> {
                String secret = password.getText().toString();
                password.setText("");
                read(file -> Core.unlock(file.getPath(), secret, ""), () -> {});
            });
        }
        if (device || BiometricUnlock.enabled(this)) {
            button(body, device ? "Unlock" : "Use biometrics", () -> {
                try {
                    prompt = BiometricUnlock.unlock(this, device, key -> {
                        byte[] copy = key.clone();
                        read(file -> Core.unlock(file.getPath(), copy), () -> Arrays.fill(copy, (byte) 0));
                    }, this::error);
                } catch (Exception error) { error(error.getMessage()); }
            });
        }
        button(body, "Cancel", this::finish);
    }

    private void read(Open open, Runnable cleanup) {
        if (save != null) {
            chooseSave(open, cleanup, save);
            return;
        }
        page("Unlocking Sifra");
        worker.execute(() -> {
            ArrayList<Login> logins = new ArrayList<>();
            String problem = null;
            try {
                Core.run(0, "configure", new File(getNoBackupFilesDir(), "vault-keys").getPath());
                File[] files = autofillVaults();
                if (files != null) for (File file : files) {
                    long session = open.use(file);
                    try {
                        JSONArray entries = ((JSONObject) Core.run(session, "entries")).getJSONArray("entries");
                        for (int i = 0; i < entries.length(); i++) {
                            JSONObject entry = entries.getJSONObject(i);
                            JSONArray sections = entry.getJSONArray("sections");
                            for (int j = 0; j < sections.length(); j++) {
                                Login login = Login.read(entry.getString("title"), sections.getJSONObject(j), oneTimeCode);
                                if (login != null && (login.appIdentity.isEmpty() ||
                                    (domain == null && login.appIdentity.equals(appIdentity)))) logins.add(login);
                            }
                        }
                    } finally { Core.close(session); }
                }
            } catch (Exception error) { problem = error.getMessage(); }
            finally { cleanup.run(); }
            String failure = problem;
            runOnUiThread(() -> {
                if (!foreground || isFinishing()) return;
                if (failure != null) { credentials(); error(failure); }
                else choose(logins);
            });
        });
    }

    private File[] autofillVaults() {
        return new File(getNoBackupFilesDir(), "vaults").listFiles((dir, name) -> name.endsWith(".vault") &&
            getSharedPreferences("autofill", MODE_PRIVATE).getBoolean(name, false));
    }

    private static final class Update {
        final File file;
        final String entry, password, title;
        Update(File file, String entry, String password, String title) {
            this.file = file;
            this.entry = entry;
            this.password = password;
            this.title = title;
        }
    }

    private static ArrayList<Update> updates(File file, long session, SifraAutofillService.PendingSave save) throws Exception {
        ArrayList<Update> updates = new ArrayList<>();
        if (save.user.isEmpty()) return updates;
        JSONArray entries = ((JSONObject) Core.run(session, "entries")).getJSONArray("entries");
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            JSONArray sections = entry.getJSONArray("sections");
            for (int j = 0; j < sections.length(); j++) {
                JSONObject section = sections.getJSONObject(j);
                Login login = Login.read(entry.optString("title"), section, false);
                if (login == null || !save.user.equals(login.user)) continue;
                if (matchesSave(login, save)) updates.add(new Update(file, entry.getString("id"), login.passwordID, login.title));
            }
        }
        return updates;
    }

    private void chooseSave(Open open, Runnable cleanup, SifraAutofillService.PendingSave request) {
        page("Unlocking Sifra");
        clearSaveKey = cleanup;
        worker.execute(() -> {
            ArrayList<Update> options = new ArrayList<>();
            File[] candidates = autofillVaults();
            ArrayList<File> files = new ArrayList<>();
            Exception failure = null;
            try {
                if (candidates != null) for (File file : candidates) {
                    if (!new CloudStore(this, file).readOnly()) files.add(file);
                }
                if (files.isEmpty()) throw new IOException("Enable AutoFill for a writable vault in Sifra.");
                for (File file : files) {
                    long handle = open.use(file);
                    try { options.addAll(updates(file, handle, request)); }
                    finally { Core.close(handle); }
                }
            } catch (Exception error) { failure = error; }
            Exception error = failure;
            runOnUiThread(() -> {
                if (!foreground || isFinishing()) return;
                if (error != null) {
                    cleanup.run();
                    clearSaveKey = null;
                    credentials();
                    error(error.getMessage());
                    return;
                }
                page("Save password");
                for (Update option : options) button(body, "Update " + option.title + "\n" + vaultName(option.file),
                    () -> confirmSave(open, request, option.file, option));
                for (File file : files) button(body, "New entry\n" + vaultName(file),
                    () -> confirmSave(open, request, file, null));
                button(body, "Cancel", this::finish);
            });
        });
    }

    private void confirmSave(Open open, SifraAutofillService.PendingSave request, File file, Update update) {
        String title = update == null ? "Save to " + vaultName(file) + "?" : "Update " + update.title + "?";
        new AlertDialog.Builder(this).setCancelable(false).setTitle(title)
            .setMessage(request.domain == null ? request.app : request.domain + "\n" + request.app)
            .setNegativeButton("Cancel", null).setPositiveButton("Save", (dialog, button) -> {
                page("Saving password");
                worker.execute(() -> {
                    long handle = 0;
                    try {
                        if (!getSharedPreferences("autofill", MODE_PRIVATE).getBoolean(file.getName(), false)) {
                            throw new IOException("AutoFill is disabled for this vault.");
                        }
                        CloudStore store = new CloudStore(this, file);
                        store.requireWritable();
                        handle = open.use(file);
                        JSONObject entry;
                        if (update == null) {
                            entry = (JSONObject) Core.run(handle, "blank");
                            entry.put("title", request.domain == null ? request.app : request.domain);
                            JSONArray fields = entry.getJSONArray("sections").getJSONObject(0).getJSONArray("fields");
                            fields.put(field("Username", request.user, "Text"));
                            fields.put(field("Password", request.password, "Secret"));
                            if (request.domain != null) fields.put(field("Website", "https://" + request.domain, "Url"));
                            else fields.put(field("Android app", request.appIdentity, "Text"));
                        } else {
                            entry = updatePassword(handle, update, request);
                        }
                        if (!foreground) throw new IOException("The save was cancelled.");
                        Core.run(handle, "save", entry.toString());
                        runOnUiThread(() -> {
                            if (foreground) android.widget.Toast.makeText(this, "Password saved", android.widget.Toast.LENGTH_SHORT).show();
                            finish();
                        });
                        try { CloudStore.sync(store, handle); }
                        catch (Exception error) {
                            android.util.Log.w("Sifra", "Password saved locally. Cloud sync will retry when the vault is opened.");
                        }
                    } catch (Exception error) {
                        runOnUiThread(() -> {
                            if (!foreground) return;
                            page("Could not save password");
                            button(body, "Done", this::finish);
                            error(error.getMessage());
                        });
                    } finally { Core.close(handle); }
                });
            }).show();
    }

    private static boolean matchesSave(Login login, SifraAutofillService.PendingSave save) {
        return login != null && save.user.equals(login.user) && (save.domain == null
            ? save.appIdentity.equals(login.appIdentity) : save.domain.equalsIgnoreCase(login.site) && login.appIdentity.isEmpty());
    }

    private static JSONObject updatePassword(long handle, Update update, SifraAutofillService.PendingSave request) throws Exception {
        JSONArray entries = ((JSONObject) Core.run(handle, "entries")).getJSONArray("entries");
        for (int i = 0; i < entries.length(); i++) {
            JSONObject entry = entries.getJSONObject(i);
            if (!update.entry.equals(entry.optString("id"))) continue;
            JSONArray sections = entry.getJSONArray("sections");
            for (int j = 0; j < sections.length(); j++) {
                JSONObject section = sections.getJSONObject(j);
                Login login = Login.read(entry.optString("title"), section, false);
                if (!matchesSave(login, request) || !update.password.equals(login.passwordID)) continue;
                JSONArray fields = section.getJSONArray("fields");
                for (int k = 0; k < fields.length(); k++) {
                    JSONObject field = fields.getJSONObject(k);
                    if (update.password.equals(field.optString("id"))) {
                        field.put("value", request.password);
                        return entry;
                    }
                }
            }
        }
        throw new IOException("The selected login changed. Try saving again.");
    }

    private static JSONObject field(String label, String value, String kind) throws Exception {
        return new JSONObject().put("id", java.util.UUID.randomUUID().toString()).put("label", label)
            .put("kind", kind).put("value", value);
    }

    private static String vaultName(File file) { return file.getName().substring(0, file.getName().length() - 6); }

    private void choose(ArrayList<Login> logins) {
        page(oneTimeCode ? "Choose a one-time code" : "Choose a credential");
        EditText search = new EditText(this);
        search.setHint("Search credentials");
        search.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        body.addView(search);
        LinearLayout rows = new LinearLayout(this);
        rows.setOrientation(LinearLayout.VERTICAL);
        body.addView(rows);
        Runnable render = () -> {
            rows.removeAllViews();
            String term = search.getText().toString().trim().toLowerCase(Locale.ROOT);
            int visible = 0;
            for (Login login : logins) {
                if (term.isEmpty() && domain != null && !domain.equalsIgnoreCase(login.site)) continue;
                if (!(login.title + " " + login.user + " " + login.site).toLowerCase(Locale.ROOT).contains(term)) continue;
                if (++visible > 40) break;
                button(rows, login.title + (login.user.isEmpty() ? "" : "\n" + login.user), () -> confirm(login));
            }
            if (visible == 0) {
                TextView empty = new TextView(this);
                empty.setText("No matching credentials");
                rows.addView(empty);
            }
        };
        search.addTextChangedListener(new TextWatcher() {
            public void beforeTextChanged(CharSequence value, int start, int count, int after) {}
            public void onTextChanged(CharSequence value, int start, int before, int count) { render.run(); }
            public void afterTextChanged(Editable value) {}
        });
        button(body, "Cancel", this::finish);
        render.run();
    }

    private void confirm(Login login) {
        new AlertDialog.Builder(this).setCancelable(false).setTitle("Fill " + login.title + "?")
            .setMessage("Sifra will send this " + (oneTimeCode ? "one-time code" : "credential") + " to " + target + ".")
            .setNegativeButton("Cancel", null)
            .setPositiveButton("Fill", (dialog, which) -> {
                RemoteViews label = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
                label.setTextViewText(android.R.id.text1, login.title);
                String value = login.password;
                if (oneTimeCode) {
                    try { value = ((JSONObject) Core.run(0, "totp", login.password)).getString("code"); }
                    catch (Exception error) { error(error.getMessage()); return; }
                }
                Dataset.Builder fill = new Dataset.Builder(label).setValue(passwordId, AutofillValue.forText(value));
                if (usernameId != null && !login.user.isEmpty()) fill.setValue(usernameId, AutofillValue.forText(login.user));
                setResult(RESULT_OK, new Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, fill.build()));
                finish();
            }).show();
    }

    private void button(LinearLayout parent, String text, Runnable click) {
        Button button = new Button(this);
        button.setText(text);
        flow.style(button, false);
        button.setOnClickListener(v -> click.run());
        parent.addView(button);
    }

    private void error(String message) {
        if (foreground && !isFinishing()) new AlertDialog.Builder(this).setCancelable(false).setMessage(message == null ? "Could not unlock Sifra." : message)
            .setPositiveButton("OK", null).show();
    }

    private static final class Login {
        String title, user = "", password = "", site = "", appIdentity = "", passwordID = "";

        static Login read(String title, JSONObject section, boolean oneTimeCode) throws Exception {
            Login login = new Login();
            login.title = title;
            JSONArray fields = section.getJSONArray("fields");
            int passwords = 0;
            for (int i = 0; i < fields.length(); i++) {
                JSONObject field = fields.getJSONObject(i);
                String kind = field.getString("kind"), name = field.getString("label"), value = field.getString("value");
                if (value.isEmpty()) continue;
                if (oneTimeCode ? kind.equals("OneTimeCode") : kind.equals("Secret") && name.equalsIgnoreCase("password")) {
                    login.password = value;
                    login.passwordID = field.optString("id");
                    passwords++;
                }
                if (kind.equals("Text") && name.equals("Android app")) login.appIdentity = value;
                if ((kind.equals("Text") || kind.equals("Email")) &&
                    (name.equalsIgnoreCase("Username") || (login.user.isEmpty() && name.equalsIgnoreCase("Email")))) login.user = value;
                if (kind.equals("Url") && login.site.isEmpty()) {
                    try {
                        java.net.URI url = java.net.URI.create(value.contains("://") ? value : "https://" + value);
                        if ("https".equalsIgnoreCase(url.getScheme()) && url.getUserInfo() == null && url.getHost() != null) login.site = url.getHost();
                    } catch (IllegalArgumentException ignored) {}
                }
            }
            return passwords == 1 ? login : null;
        }
    }
}
