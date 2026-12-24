package com.sifra.vault;

import android.app.PendingIntent;
import android.app.assist.AssistStructure;
import android.content.Intent;
import android.os.CancellationSignal;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.service.autofill.AutofillService;
import android.service.autofill.Dataset;
import android.service.autofill.FillCallback;
import android.service.autofill.FillRequest;
import android.service.autofill.FillResponse;
import android.service.autofill.SaveCallback;
import android.service.autofill.SaveRequest;
import android.service.autofill.SaveInfo;
import android.text.InputType;
import android.view.autofill.AutofillId;
import android.view.autofill.AutofillValue;
import android.widget.RemoteViews;
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

@SuppressWarnings("deprecation")
public final class SifraAutofillService extends AutofillService {
    static final String SAVE_PASSWORD = "com.sifra.vault.SAVE_PASSWORD";
    private static final AtomicInteger nextRequest = new AtomicInteger();
    private static final AtomicReference<PendingSave> pendingSave = new AtomicReference<>();

    static final class PendingSave {
        final int request;
        final String app, domain, user, password, appIdentity;
        PendingSave(int request, String app, String domain, String user, String password, String appIdentity) {
            this.request = request;
            this.app = app;
            this.domain = domain;
            this.user = user;
            this.password = password;
            this.appIdentity = appIdentity;
        }
    }

    static PendingSave takeSave(int request) {
        PendingSave save = pendingSave.get();
        return save != null && save.request == request && pendingSave.compareAndSet(save, null) ? save : null;
    }

    @Override public void onFillRequest(FillRequest request, CancellationSignal cancellation, FillCallback callback) {
        try {
            if (request.getFillContexts().isEmpty() || cancellation.isCanceled()) { callback.onSuccess(null); return; }
            AssistStructure structure = request.getFillContexts().get(request.getFillContexts().size() - 1).getStructure();
            String target = structure.getActivityComponent().getPackageName();
            if (target.equals(getPackageName())) { callback.onSuccess(null); return; }
            List<AssistStructure.ViewNode> passwords = new ArrayList<>(), newPasswords = new ArrayList<>();
            List<AssistStructure.ViewNode> users = new ArrayList<>(), codes = new ArrayList<>();
            for (AssistStructure.ViewNode node : nodes(structure)) {
                    if (node.getAutofillId() != null && node.getAutofillType() == android.view.View.AUTOFILL_TYPE_TEXT) {
                        if (isCode(node)) codes.add(node);
                        else if (hasHint(node, "newPassword")) newPasswords.add(node);
                        else if (isPassword(node)) passwords.add(node);
                        else if (hasHint(node, "username", "emailAddress", "newUsername")) users.add(node);
                    }
            }
            boolean oneTimeCode = codes.size() == 1 && codes.get(0).isFocused();
            FillResponse.Builder response = new FillResponse.Builder();
            AssistStructure.ViewNode savePassword = newPasswords.size() == 1 || newPasswords.size() == 2 ? newPasswords.get(0)
                : newPasswords.isEmpty() && passwords.size() == 1 ? passwords.get(0) : null;
            AssistStructure.ViewNode confirmation = newPasswords.size() == 2 ? newPasswords.get(1) : null;
            boolean canSave = !oneTimeCode && savePassword != null && configureSave(response, target, savePassword, confirmation, users);
            if (canSave && (!newPasswords.isEmpty() || passwords.size() != 1)) { callback.onSuccess(response.build()); return; }
            if (!oneTimeCode && passwords.size() != 1) { callback.onSuccess(null); return; }
            AssistStructure.ViewNode field = oneTimeCode ? codes.get(0) : passwords.get(0);
            AutofillId username = !oneTimeCode && users.size() == 1 && java.util.Objects.equals(users.get(0).getWebDomain(), field.getWebDomain())
                ? users.get(0).getAutofillId() : null;
            Intent open = new Intent(this, AutofillActivity.class)
                .putExtra("target", target).putExtra("domain", field.getWebDomain()).putExtra("code", oneTimeCode)
                .putExtra("passwordId", field.getAutofillId()).putExtra("usernameId", username);
            if (field.getWebDomain() == null) {
                String identity = appIdentity(target);
                if (identity != null) open.putExtra("appIdentity", target + " " + identity);
            }
            PendingIntent pending = PendingIntent.getActivity(this, nextRequest.incrementAndGet(), open,
                PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_IMMUTABLE);
            RemoteViews view = new RemoteViews(getPackageName(), android.R.layout.simple_list_item_1);
            view.setTextViewText(android.R.id.text1, oneTimeCode ? "Choose a one-time code from Sifra" : "Choose a credential from Sifra");
            Dataset.Builder dataset = new Dataset.Builder(view).setAuthentication(pending.getIntentSender())
                .setValue(field.getAutofillId(), null);
            if (username != null) dataset.setValue(username, null);
            callback.onSuccess(response.addDataset(dataset.build()).build());
        } catch (RuntimeException error) {
            callback.onSuccess(null);
        }
    }

    private boolean configureSave(FillResponse.Builder response, String app, AssistStructure.ViewNode password,
                                  AssistStructure.ViewNode confirmation, List<AssistStructure.ViewNode> users) {
        String identity = appIdentity(app);
        if (identity == null) return false;
        String domain = password.getWebDomain() == null ? null : trustedDomain(app, identity, password);
        if (password.getWebDomain() != null && domain == null) return false;
        if (confirmation != null && !sameWebOrigin(password, confirmation)) return false;
        AutofillId username = users.size() == 1 && java.util.Objects.equals(users.get(0).getWebDomain(), password.getWebDomain()) &&
            java.util.Objects.equals(users.get(0).getWebScheme(), password.getWebScheme()) ? users.get(0).getAutofillId() : null;
        AutofillId[] required = confirmation == null ? new AutofillId[]{password.getAutofillId()}
            : new AutofillId[]{password.getAutofillId(), confirmation.getAutofillId()};
        SaveInfo.Builder info = new SaveInfo.Builder(SaveInfo.SAVE_DATA_TYPE_PASSWORD, required);
        if (username != null) info.setOptionalIds(new AutofillId[]{username});
        Bundle state = new Bundle();
        state.putParcelable("password", password.getAutofillId());
        state.putParcelable("username", username);
        if (confirmation != null) state.putParcelable("confirmation", confirmation.getAutofillId());
        state.putString("app", app);
        state.putString("identity", identity);
        state.putString("domain", domain);
        response.setSaveInfo(info.build()).setClientState(state);
        return true;
    }

    private static boolean sameWebOrigin(AssistStructure.ViewNode first, AssistStructure.ViewNode second) {
        return java.util.Objects.equals(first.getWebDomain(), second.getWebDomain()) &&
            java.util.Objects.equals(first.getWebScheme(), second.getWebScheme());
    }

    private static List<AssistStructure.ViewNode> nodes(AssistStructure structure) {
        List<AssistStructure.ViewNode> result = new ArrayList<>();
        ArrayDeque<AssistStructure.ViewNode> queue = new ArrayDeque<>();
        for (int i = 0; i < structure.getWindowNodeCount(); i++) queue.add(structure.getWindowNodeAt(i).getRootViewNode());
        while (!queue.isEmpty()) {
            AssistStructure.ViewNode node = queue.removeFirst();
            result.add(node);
            for (int j = 0; j < node.getChildCount(); j++) queue.addLast(node.getChildAt(j));
        }
        return result;
    }

    private String appIdentity(String app) {
        try {
            android.content.pm.PackageInfo info = getPackageManager().getPackageInfo(app, android.content.pm.PackageManager.GET_SIGNING_CERTIFICATES);
            android.content.pm.Signature[] signatures = info.signingInfo.getApkContentsSigners();
            if (signatures.length != 1) return null;
            return PasskeyCeremony.fingerprint(java.security.MessageDigest.getInstance("SHA-256").digest(signatures[0].toByteArray()));
        } catch (Exception error) { return null; }
    }

    private static String trustedDomain(String app, String identity, AssistStructure.ViewNode node) {
        String domain = node.getWebDomain();
        if (domain == null || !"https".equalsIgnoreCase(node.getWebScheme()) || !PasskeyCeremony.trustedBrowser(app, identity)) return null;
        String host = domain.toLowerCase(java.util.Locale.ROOT);
        return host.length() <= 253 && host.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)+") ? host : null;
    }

    private static String autofillText(AssistStructure.ViewNode node) {
        AutofillValue value = node.getAutofillValue();
        return value != null && value.isText() && value.getTextValue() != null ? value.getTextValue().toString() : "";
    }

    private static boolean isCode(AssistStructure.ViewNode node) {
        if (hasHint(node, "oneTimeCode", "one-time-code")) return true;
        android.view.ViewStructure.HtmlInfo html = node.getHtmlInfo();
        if (html != null && html.getAttributes() != null) {
            for (android.util.Pair<String,String> attr : html.getAttributes()) {
                if ("autocomplete".equalsIgnoreCase(attr.first) && "one-time-code".equalsIgnoreCase(attr.second)) return true;
            }
        }
        return false;
    }

    private static boolean isPassword(AssistStructure.ViewNode node) {
        if (hasHint(node, "newPassword", "newUsername")) return false;
        int type = node.getInputType();
        int variation = type & InputType.TYPE_MASK_VARIATION;
        return hasHint(node, "password") || ((type & InputType.TYPE_MASK_CLASS) == InputType.TYPE_CLASS_TEXT &&
            (variation == InputType.TYPE_TEXT_VARIATION_PASSWORD || variation == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD));
    }

    private static boolean hasHint(AssistStructure.ViewNode node, String... names) {
        String[] hints = node.getAutofillHints();
        if (hints != null) for (String hint : hints) for (String name : names) if (name.equalsIgnoreCase(hint)) return true;
        android.view.ViewStructure.HtmlInfo html = node.getHtmlInfo();
        if (html != null && html.getAttributes() != null) {
            for (android.util.Pair<String, String> value : html.getAttributes()) {
                if (!"autocomplete".equalsIgnoreCase(value.first) || value.second == null) continue;
                for (String part : value.second.split("\\s+")) for (String name : names) {
                    if (name.equalsIgnoreCase(part.replace("-", "")) ||
                        ("password".equals(name) && "current-password".equalsIgnoreCase(part)) ||
                        ("emailAddress".equals(name) && "email".equalsIgnoreCase(part))) return true;
                }
            }
        }
        return false;
    }

    @Override public void onSaveRequest(SaveRequest request, SaveCallback callback) {
        try {
            Bundle state = request.getClientState();
            if (state == null || request.getFillContexts().isEmpty()) throw new IllegalArgumentException();
            AssistStructure structure = request.getFillContexts().get(request.getFillContexts().size() - 1).getStructure();
            String app = structure.getActivityComponent().getPackageName();
            String identity = appIdentity(app);
            if (!app.equals(state.getString("app")) || identity == null || !identity.equals(state.getString("identity"))) {
                throw new IllegalArgumentException();
            }
            String domain = state.getString("domain"), password = "", user = "", confirmation = "";
            for (AssistStructure.ViewNode node : nodes(structure)) {
                if (domain != null ? !domain.equals(trustedDomain(app, identity, node)) : node.getWebDomain() != null) continue;
                AutofillId id = node.getAutofillId();
                if (id == null) continue;
                if (id.equals(state.getParcelable("password"))) password = autofillText(node);
                if (id.equals(state.getParcelable("username"))) user = autofillText(node);
                if (id.equals(state.getParcelable("confirmation"))) confirmation = autofillText(node);
            }
            if (password.isEmpty() || password.length() > 4096 || user.length() > 4096 ||
                password.indexOf(0) >= 0 || user.indexOf(0) >= 0 ||
                (state.containsKey("confirmation") && !password.equals(confirmation))) throw new IllegalArgumentException();
            int id = nextRequest.incrementAndGet();
            PendingSave save = new PendingSave(id, app, domain, user, password, app + " " + identity);
            Intent open = new Intent(this, AutofillActivity.class).setAction(SAVE_PASSWORD).putExtra("saveRequest", id);
            PendingIntent intent = PendingIntent.getActivity(this, id, open,
                PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_IMMUTABLE);
            pendingSave.set(save);
            new Handler(Looper.getMainLooper()).postDelayed(() -> takeSave(id), 60_000);
            callback.onSuccess(intent.getIntentSender());
        } catch (RuntimeException error) {
            callback.onFailure("Could not verify the submitted login.");
        }
    }
}
