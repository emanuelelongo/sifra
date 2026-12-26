package com.sifra.vault;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.credentials.CreateCredentialResponse;
import android.credentials.Credential;
import android.credentials.CredentialOption;
import android.credentials.GetCredentialResponse;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.service.credentials.CallingAppInfo;
import android.service.credentials.CreateCredentialRequest;
import android.service.credentials.GetCredentialRequest;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ArrayAdapter;
import android.widget.Spinner;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.json.JSONArray;
import org.json.JSONObject;
import static android.service.credentials.CredentialProviderService.*;

public final class PasskeyActivity extends Activity {
    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    private LinearLayout body;
    private FlowView flow;
    private Bundle request;
    private CallingAppInfo caller;
    private boolean create;
    private boolean triedAutomaticUnlock;
    private boolean pickingExistingEntry;
    private volatile boolean active;
    private CancellationSignal prompt;
    private byte[] archiveKey;
    private String master;
    private PasskeyCeremony ceremony;
    private JSONArray records;
    private File[] vaults;
    private final ArrayList<PasskeyChoice> matches = new ArrayList<>();
    private final ArrayList<PasskeyChoice> destinations = new ArrayList<>();
    private final ArrayList<File> writableVaults = new ArrayList<>();

    private static final class PasskeyChoice {
        final File vault;
        final JSONObject entry, passkey;
        PasskeyChoice(File vault, JSONObject entry, JSONObject passkey) {
            this.vault = vault;
            this.entry = entry;
            this.passkey = passkey;
        }
    }

    interface Work { void run() throws Exception; }
    interface Continue { void run() throws Exception; }

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        getOnBackInvokedDispatcher().registerOnBackInvokedCallback(
            android.window.OnBackInvokedDispatcher.PRIORITY_DEFAULT, this::onBackPressed);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        flow = new FlowView(this);
        create = getIntent().getBooleanExtra("sifraCreate", false);
        try {
            if (create) {
                CreateCredentialRequest data = getIntent().getParcelableExtra(EXTRA_CREATE_CREDENTIAL_REQUEST, CreateCredentialRequest.class);
                if (data == null || !PasskeyProvider.TYPE.equals(data.getType())) { finish(); return; }
                caller = data.getCallingAppInfo();
                request = data.getData();
            } else {
                GetCredentialRequest data = getIntent().getParcelableExtra(EXTRA_GET_CREDENTIAL_REQUEST, GetCredentialRequest.class);
                if (data == null) { finish(); return; }
                caller = data.getCallingAppInfo();
                for (CredentialOption candidate : data.getCredentialOptions()) {
                    if (PasskeyProvider.TYPE.equals(candidate.getType())) {
                        if (request != null) { finish(); return; }
                        request = candidate.getCredentialRetrievalData();
                    }
                }
            }
            if (request == null || caller == null) { finish(); return; }
            Core.run(0, "configure", new File(getNoBackupFilesDir(), "vault-keys").getPath());
            unlock();
        } catch (Exception error) { fail(error); }
    }

    @Override protected void onStart() { super.onStart(); active = true; }
    @Override protected void onStop() {
        active = false;
        if (prompt != null) prompt.cancel();
        if (body != null) body.removeAllViews();
        finish();
        super.onStop();
    }
    @Override protected void onDestroy() {
        worker.execute(() -> {
            if (archiveKey != null) Arrays.fill(archiveKey, (byte) 0);
            archiveKey = null; master = null; records = null;
            matches.clear();
            destinations.clear();
            writableVaults.clear();
        });
        worker.shutdown();
        super.onDestroy();
    }

    private void unlock() throws Exception {
        page(create ? "Save a passkey" : "Sign in with a passkey");
        label(caller.getPackageName(), 16);
        boolean device = Core.deviceMode();
        if (!device) {
            EditText password = new EditText(this);
            password.setHint("Master password");
            password.setInputType(InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD);
            password.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
            password.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
            password.setSaveEnabled(false);
            body.addView(password);
            button("Unlock", () -> {
                master = password.getText().toString();
                password.setText("");
                load();
            });
        }
        if (device || BiometricUnlock.enabled(this)) {
            TextView feedback = new TextView(this);
            feedback.setTextColor(flow.text);
            Continue authenticate = () -> {
                try {
                    prompt = BiometricUnlock.unlock(this, device, key -> {
                        archiveKey = key.clone();
                        load();
                    }, feedback::setText);
                } catch (Exception error) { feedback.setText(error.getMessage()); }
            };
            button(device ? "Unlock" : "Use biometrics", authenticate);
            body.addView(feedback);
            if (!triedAutomaticUnlock) {
                triedAutomaticUnlock = true;
                body.post(() -> {
                    if (active && !isFinishing()) attempt(authenticate);
                });
            }
        }
    }

    private long open(File file) throws Exception {
        return archiveKey == null ? Core.unlock(file.getPath(), master, "") : Core.unlock(file.getPath(), archiveKey);
    }

    private void load() {
        run("Checking passkeys", () -> {
            vaults = new File(getNoBackupFilesDir(), "vaults").listFiles((dir, n) -> n.endsWith(".vault") &&
                getSharedPreferences("autofill", MODE_PRIVATE).getBoolean(n, false));
            if (vaults == null || vaults.length == 0) throw new IOException("Enable AutoFill for a vault in Sifra.");
            Arrays.sort(vaults, java.util.Comparator.comparing(PasskeyActivity::vaultName, String.CASE_INSENSITIVE_ORDER));
            long proof = open(vaults[0]);
            Core.close(proof);
            ceremony = new PasskeyCeremony(request, caller, create);
            records = new JSONArray();
            matches.clear();
            destinations.clear();
            writableVaults.clear();
            for (File file : vaults) {
                boolean writable = create && !new CloudStore(this, file).readOnly();
                if (writable) writableVaults.add(file);
                long handle = open(file);
                try {
                    JSONArray entries = ((JSONObject) Core.run(handle, "entries")).getJSONArray("entries");
                    for (int i = 0; i < entries.length(); i++) {
                        JSONObject entry = entries.getJSONObject(i);
                        JSONArray passkeys = entry.getJSONArray("passkeys");
                        if (writable) {
                            destinations.add(new PasskeyChoice(file, entry, null));
                        }
                        for (int j = 0; j < passkeys.length(); j++) {
                            JSONObject passkey = passkeys.getJSONObject(j);
                            if (ceremony.matches(passkey)) {
                                if (create) records.put(passkey); else matches.add(new PasskeyChoice(file, entry, passkey));
                            }
                        }
                    }
                } finally { Core.close(handle); }
            }
        }, this::choose);
    }

    private void choose() {
        pickingExistingEntry = false;
        page(create ? "Save passkey for " + ceremony.party : "Sign in to " + ceremony.party);
        if (create) {
            label(ceremony.title, 17);
            if (writableVaults.isEmpty()) {
                label("Enable AutoFill for a writable vault in Sifra.", 17);
                return;
            }
            Spinner vault = vaultPicker(false);
            button("Create entry", () -> confirm("Create passkey", () -> register(
                writableVaults.get(vault.getSelectedItemPosition()), null)));
            if (!destinations.isEmpty()) {
                label("or", 14);
                button("Add to existing entry", this::chooseExistingEntry);
            }
        } else {
            if (matches.isEmpty()) label("No matching passkeys", 17);
            for (PasskeyChoice choice : matches) button(choice.passkey.optString("user_name") + "\n" +
                choice.entry.optString("title") + " · " + vaultName(choice.vault), () ->
                confirm("Use passkey", () -> sign(choice)));
        }
    }

    private static String vaultName(File file) { return file.getName().substring(0, file.getName().length() - 6); }

    private Spinner vaultPicker(boolean all) {
        ArrayList<String> names = new ArrayList<>();
        if (all) names.add("All vaults");
        for (File vault : writableVaults) names.add(vaultName(vault));
        Spinner picker = new Spinner(this);
        picker.setContentDescription("Choose vault");
        ArrayAdapter<String> options = new ArrayAdapter<>(this, android.R.layout.simple_spinner_item, names);
        options.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        picker.setAdapter(options);
        body.addView(picker);
        return picker;
    }

    @Override public void onBackPressed() {
        if (pickingExistingEntry) choose();
        else super.onBackPressed();
    }

    private void chooseExistingEntry() {
        pickingExistingEntry = true;
        body = flow.content(flow.page("Add to existing entry", this::choose));
        Spinner vault = vaultPicker(true);
        EditText search = new EditText(this);
        search.setHint("Search entries");
        search.setSingleLine(true);
        search.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        search.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        search.setSaveEnabled(false);
        flow.style(search);
        body.addView(search);
        LinearLayout results = new LinearLayout(this);
        results.setOrientation(LinearLayout.VERTICAL);
        body.addView(results);
        ArrayList<PasskeyChoice> sorted = new ArrayList<>(destinations);
        sorted.sort(java.util.Comparator.comparing(choice -> choice.entry.optString("title"), String.CASE_INSENSITIVE_ORDER));
        Runnable render = () -> {
            results.removeAllViews();
            int index = vault.getSelectedItemPosition() - 1;
            String query = search.getText().toString().trim().toLowerCase(java.util.Locale.ROOT);
            for (PasskeyChoice choice : sorted) {
                if (index >= 0 && !choice.vault.equals(writableVaults.get(index))) continue;
                String name = choice.entry.optString("title");
                if (name.isEmpty()) name = "Untitled";
                if (!name.toLowerCase(java.util.Locale.ROOT).contains(query)) continue;
                Button item = new Button(this);
                item.setText(name + (index < 0 ? " · " + vaultName(choice.vault) : ""));
                flow.style(item, false);
                item.setOnClickListener(v -> confirm("Save passkey", () -> register(choice.vault, choice.entry.optString("id"))));
                results.addView(item);
            }
            if (results.getChildCount() == 0) {
                TextView empty = new TextView(this);
                empty.setText("No matching entries");
                empty.setTextColor(flow.text);
                results.addView(empty);
            }
        };
        vault.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener() {
            @Override public void onItemSelected(android.widget.AdapterView<?> parent, View view, int position, long id) { render.run(); }
            @Override public void onNothingSelected(android.widget.AdapterView<?> parent) { render.run(); }
        });
        search.addTextChangedListener(new android.text.TextWatcher() {
            @Override public void beforeTextChanged(CharSequence value, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence value, int start, int before, int count) { render.run(); }
            @Override public void afterTextChanged(android.text.Editable value) {}
        });
        render.run();
    }

    private void confirm(String action, Continue confirmed) {
        new AlertDialog.Builder(this).setCancelable(false).setTitle(action + " for " + ceremony.party + "?")
            .setNegativeButton("Cancel", null).setPositiveButton(action, (dialog, button) -> attempt(confirmed)).show();
    }

    private void register(File file, String entryID) {
        pickingExistingEntry = false;
        run("Saving passkey", () -> {
            requireAutofill(file);
            CloudStore cloud = new CloudStore(this, file);
            cloud.requireWritable();
            JSONObject data = ceremony.register(records);
            long handle = open(file);
            try {
                JSONObject entry = null;
                if (entryID == null) {
                    entry = (JSONObject) Core.run(handle, "blank");
                    entry.put("title", ceremony.party);
                } else {
                    JSONArray entries = ((JSONObject) Core.run(handle, "entries")).getJSONArray("entries");
                    for (int i = 0; i < entries.length(); i++) {
                        JSONObject candidate = entries.getJSONObject(i);
                        if (entryID.equals(candidate.optString("id"))) { entry = candidate; break; }
                    }
                    if (entry == null) throw new IOException("The selected entry changed. Try registering again.");
                }
                entry.getJSONArray("passkeys").put(data.getJSONObject("record"));
                JSONObject response = data.getJSONObject("response");
                if (!active) throw new IOException("The passkey request was cancelled.");
                Core.run(handle, "save", entry.toString());
                runOnUiThread(() -> {
                    if (active && !isFinishing()) respond(response);
                });
                try { CloudStore.sync(cloud, handle); }
                catch (Exception error) {
                    android.util.Log.w("Sifra", "Passkey saved locally. Cloud sync will retry when the vault is opened.");
                }
            } finally { Core.close(handle); }
        }, null);
    }

    private void sign(PasskeyChoice choice) {
        JSONObject[] result = {null};
        run("Signing in", () -> {
            requireAutofill(choice.vault);
            result[0] = ceremony.sign(choice.passkey);
        }, () -> respond(result[0]));
    }

    private void requireAutofill(File file) throws IOException {
        if (!getSharedPreferences("autofill", MODE_PRIVATE).getBoolean(file.getName(), false)) {
            throw new IOException("AutoFill is disabled for this vault.");
        }
    }

    private void respond(JSONObject response) {
        Bundle data = new Bundle();
        data.putString(create ? "androidx.credentials.BUNDLE_KEY_REGISTRATION_RESPONSE_JSON" :
            "androidx.credentials.BUNDLE_KEY_AUTHENTICATION_RESPONSE_JSON", response.toString());
        Intent result = new Intent();
        if (create) result.putExtra(EXTRA_CREATE_CREDENTIAL_RESPONSE, new CreateCredentialResponse(data));
        else result.putExtra(EXTRA_GET_CREDENTIAL_RESPONSE, new GetCredentialResponse(new Credential(PasskeyProvider.TYPE, data)));
        setResult(RESULT_OK, result);
        finish();
    }

    private void run(String title, Work work, Continue complete) {
        page(title);
        worker.execute(() -> {
            Exception failure = null;
            try { work.run(); } catch (Exception error) { failure = error; }
            Exception error = failure;
            runOnUiThread(() -> {
                if (!active || isFinishing()) return;
                if (error != null) fail(error);
                else if (complete != null) attempt(complete);
            });
        });
    }

    private void page(String title) {
        body = flow.content(flow.page(title, this::finish));
    }

    private void label(String text, int size) {
        TextView view = new TextView(this);
        view.setText(text); view.setTextSize(size); view.setTextColor(flow.text); body.addView(view);
    }

    private void button(String text, Continue action) {
        Button button = new Button(this);
        button.setText(text); flow.style(button, false);
        button.setOnClickListener(v -> attempt(action));
        body.addView(button);
    }

    private void attempt(Continue action) { try { action.run(); } catch (Exception error) { fail(error); } }

    private void fail(Exception error) {
        new AlertDialog.Builder(this).setCancelable(false).setMessage(error.getMessage() == null ? "The passkey request failed." : error.getMessage())
            .setPositiveButton("OK", (d, which) -> finish()).show();
    }
}
