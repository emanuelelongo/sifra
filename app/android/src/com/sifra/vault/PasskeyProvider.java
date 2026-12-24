package com.sifra.vault;

import android.app.PendingIntent;
import android.app.slice.Slice;
import android.app.slice.SliceSpec;
import android.credentials.ClearCredentialStateException;
import android.credentials.CreateCredentialException;
import android.credentials.GetCredentialException;
import android.content.Intent;
import android.graphics.drawable.Icon;
import android.net.Uri;
import android.os.CancellationSignal;
import android.os.OutcomeReceiver;
import android.service.credentials.*;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicInteger;

@SuppressWarnings("deprecation")
public final class PasskeyProvider extends CredentialProviderService {
    static final String TYPE = "androidx.credentials.TYPE_PUBLIC_KEY_CREDENTIAL";
    private static final String CREATE = "androidx.credentials.provider.createEntry.SLICE_HINT_";
    private static final String GET = "androidx.credentials.provider.credentialEntry.SLICE_HINT_";
    private static final AtomicInteger next = new AtomicInteger();

    private Slice slice(boolean create, String optionId) {
        String prefix = create ? CREATE : GET;
        Slice.Builder slice = new Slice.Builder(Uri.EMPTY, new SliceSpec(create ? "CreateEntry" : TYPE, 1));
        slice.addText(create ? "Save passkey in Sifra" : "Choose a passkey from Sifra", null,
            Collections.singletonList(prefix + (create ? "USER_PROVIDER_ACCOUNT_NAME" : "USER_NAME")));
        int icon = getResources().getIdentifier("sifra_icon", "drawable", getPackageName());
        slice.addIcon(Icon.createWithResource(this, icon), null, Collections.singletonList(prefix + "PROFILE_ICON"));
        if (!create) {
            slice.addText(optionId, null, Collections.singletonList(prefix + "OPTION_ID"));
            slice.addText("Passkey", null, Collections.singletonList(prefix + "TYPE_DISPLAY_NAME"));
        }
        Intent intent = new Intent(this, PasskeyActivity.class).putExtra("sifraCreate", create);
        PendingIntent pending = PendingIntent.getActivity(this, next.incrementAndGet(), intent,
            PendingIntent.FLAG_ONE_SHOT | PendingIntent.FLAG_MUTABLE);
        slice.addAction(pending, new Slice.Builder(slice)
            .addHints(Collections.singletonList(prefix + "PENDING_INTENT")).build(), null);
        return slice.build();
    }

    private boolean hasVaults() {
        String[] names = new java.io.File(getNoBackupFilesDir(), "vaults").list((d,n) -> n.endsWith(".vault") &&
            getSharedPreferences("autofill", MODE_PRIVATE).getBoolean(n, false));
        return names != null && names.length > 0;
    }

    @Override public void onBeginGetCredential(BeginGetCredentialRequest request, CancellationSignal cancellation,
            OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException> callback) {
        BeginGetCredentialResponse.Builder entries = new BeginGetCredentialResponse.Builder();
        if (!cancellation.isCanceled() && hasVaults()) {
            for (BeginGetCredentialOption option : request.getBeginGetCredentialOptions()) {
                if (TYPE.equals(option.getType())) entries.addCredentialEntry(new CredentialEntry(option, slice(false, option.getId())));
            }
        }
        callback.onResult(entries.build());
    }

    @Override public void onBeginCreateCredential(BeginCreateCredentialRequest request, CancellationSignal cancellation,
            OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException> callback) {
        BeginCreateCredentialResponse.Builder entries = new BeginCreateCredentialResponse.Builder();
        if (!cancellation.isCanceled() && hasVaults() && TYPE.equals(request.getType())) {
            entries.addCreateEntry(new CreateEntry(slice(true, null)));
        }
        callback.onResult(entries.build());
    }

    @Override public void onClearCredentialState(ClearCredentialStateRequest request, CancellationSignal cancellation,
            OutcomeReceiver<Void, ClearCredentialStateException> callback) { callback.onResult(null); }
}
