package com.sifra.vault;

import android.content.pm.Signature;
import android.os.Bundle;
import android.service.credentials.CallingAppInfo;
import android.util.Base64;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.util.Arrays;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

final class PasskeyCeremony {
    static final String REQUEST = "androidx.credentials.BUNDLE_KEY_REQUEST_JSON";
    private static final String HASH = "androidx.credentials.BUNDLE_KEY_CLIENT_DATA_HASH";
    private static final int URL64 = Base64.URL_SAFE | Base64.NO_PADDING | Base64.NO_WRAP;
    private static final int STORE64 = Base64.NO_WRAP;
    final JSONObject options;
    final String party;
    final String title;
    final boolean create;
    private final String origin;
    private final byte[] clientData, clientHash;

    PasskeyCeremony(Bundle request, CallingAppInfo caller, boolean create) throws Exception {
        this.create = create;
        String raw = request.getString(REQUEST);
        if (raw == null || raw.length() > 262144) throw new IOException("Invalid passkey request.");
        options = new JSONObject(raw);
        String requested = (create ? options.getJSONObject("rp").getString("id") : options.getString("rpId")).toLowerCase(Locale.ROOT);
        if (requested.length() > 253 || !requested.matches("[a-z0-9-]+(?:\\.[a-z0-9-]+)+") ||
            requested.matches("[0-9.]+") || requested.endsWith(".local") || requested.endsWith(".localhost")) {
            throw new IOException("Invalid passkey site.");
        }
        party = requested;
        String challenge = options.getString("challenge");
        byte[] nonce = fromUrl(challenge);
        if (nonce.length < 16 || nonce.length > 1024) throw new IOException("Invalid passkey challenge.");
        Signature[] current = caller.getSigningInfo().getApkContentsSigners();
        if (current == null || current.length != 1) throw new IOException("Could not verify the calling app.");
        byte[] certified = sha256(current[0].toByteArray());
        byte[] suppliedHash = request.getByteArray(HASH);
        if (caller.getOrigin() != null) {
            // Release fingerprints from Google's published privileged caller list.
            if (!trustedBrowser(caller.getPackageName(), fingerprint(certified))) {
                throw new IOException("This browser cannot request passkeys from Sifra.");
            }
            URI website = URI.create(caller.getOrigin());
            String host = website.getHost();
            if (!"https".equals(website.getScheme()) || host == null || website.getUserInfo() != null ||
                website.getPath() != null && !website.getPath().isEmpty() && !"/".equals(website.getPath()) ||
                website.getQuery() != null || website.getFragment() != null ||
                !(host.equalsIgnoreCase(party) || host.toLowerCase(Locale.ROOT).endsWith("." + party)) ||
                suppliedHash == null || suppliedHash.length != 32) throw new IOException("Invalid browser passkey request.");
            origin = caller.getOrigin();
        } else {
            if (suppliedHash != null) throw new IOException("The app supplied an untrusted passkey origin.");
            Signature[] history = caller.getSigningInfo().getSigningCertificateHistory();
            JSONArray prints = new JSONArray();
            for (Signature signature : history == null ? current : history) prints.put(fingerprint(sha256(signature.toByteArray())));
            Core.run(0, "passkeyCheckApp", party, caller.getPackageName(), prints.toString());
            origin = "android:apk-key-hash:" + url64(certified);
        }
        title = create ? options.getJSONObject("user").getString("name") : party;
        if (create) {
            JSONArray algorithms = options.getJSONArray("pubKeyCredParams");
            boolean es256 = false;
            for (int i = 0; i < algorithms.length(); i++) {
                JSONObject alg = algorithms.getJSONObject(i);
                es256 |= "public-key".equals(alg.optString("type")) && alg.optInt("alg") == -7;
            }
            if (!es256 || "enterprise".equals(options.optString("attestation"))) throw new IOException("This site did not offer a supported passkey format.");
        }
        clientData = new JSONObject().put("type", create ? "webauthn.create" : "webauthn.get")
            .put("challenge", challenge).put("origin", origin).put("crossOrigin", false).toString().getBytes(StandardCharsets.UTF_8);
        clientHash = suppliedHash == null ? sha256(clientData) : suppliedHash;
    }

    boolean matches(JSONObject record) throws Exception {
        if (!party.equals(record.getString("relying_party"))) return false;
        JSONArray list = options.optJSONArray(create ? "excludeCredentials" : "allowCredentials");
        if (list == null || list.length() == 0) return !create;
        byte[] id = Base64.decode(record.getString("credential_id"), STORE64);
        for (int i = 0; i < list.length(); i++) {
            JSONObject item = list.getJSONObject(i);
            if ("public-key".equals(item.optString("type")) && MessageDigest.isEqual(id, fromUrl(item.getString("id")))) return true;
        }
        return false;
    }

    JSONObject register(JSONArray records) throws Exception {
        for (int i = 0; i < records.length(); i++) {
            if (matches(records.getJSONObject(i))) throw new IOException("A passkey for this account already exists.");
        }
        JSONObject user = options.getJSONObject("user");
        byte[] handle = fromUrl(user.getString("id"));
        if (handle.length == 0 || handle.length > 64 || title.isEmpty() || title.length() > 1024) throw new IOException("Invalid passkey user.");
        byte[] id = new byte[32];
        new SecureRandom().nextBytes(id);
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        java.security.KeyPair pair = generator.generateKeyPair();
        ECPrivateKey secret = (ECPrivateKey) pair.getPrivate();
        ECPublicKey pub = (ECPublicKey) pair.getPublic();
        byte[] scalar = fixed(secret.getS());
        JSONObject record;
        try {
            record = new JSONObject().put("credential_id", Base64.encodeToString(id, STORE64))
                .put("relying_party", party).put("user_name", title)
                .put("user_handle", Base64.encodeToString(handle, STORE64))
                .put("private_key", Base64.encodeToString(scalar, STORE64));
        } finally { Arrays.fill(scalar, (byte) 0); }
        byte[] cose = concat(new byte[]{(byte)0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32},
            fixed(pub.getW().getAffineX()), new byte[]{0x22, 0x58, 32}, fixed(pub.getW().getAffineY()));
        byte[] data = concat(authData(0x4d), new byte[16], new byte[]{0, (byte)id.length}, id, cose);
        byte[] attestation = concat(new byte[]{(byte)0xa3}, cbor("fmt"), cbor("none"), cbor("attStmt"),
            new byte[]{(byte)0xa0}, cbor("authData"), new byte[]{0x58, (byte)data.length}, data);
        JSONObject response = response(id, new JSONObject().put("clientDataJSON", url64(clientData))
            .put("attestationObject", url64(attestation)).put("transports", new JSONArray().put("internal")));
        return new JSONObject().put("record", record).put("response", response);
    }

    JSONObject sign(JSONObject record) throws Exception {
        if (!matches(record)) throw new IOException("This passkey does not match the request.");
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
        parameters.init(new ECGenParameterSpec("secp256r1"));
        byte[] scalar = Base64.decode(record.getString("private_key"), STORE64);
        if (scalar.length != 32) { Arrays.fill(scalar, (byte) 0); throw new IOException("Invalid saved passkey."); }
        java.security.PrivateKey key;
        try {
            key = KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(new BigInteger(1, scalar),
                parameters.getParameterSpec(ECParameterSpec.class)));
        } finally { Arrays.fill(scalar, (byte) 0); }
        java.security.Signature signer = java.security.Signature.getInstance("SHA256withECDSA");
        signer.initSign(key);
        byte[] data = authData(0x0d);
        signer.update(data);
        signer.update(clientHash);
        JSONObject signed = new JSONObject().put("clientDataJSON", url64(clientData))
            .put("authenticatorData", url64(data)).put("signature", url64(signer.sign()))
            .put("userHandle", url64(Base64.decode(record.getString("user_handle"), STORE64)));
        return response(Base64.decode(record.getString("credential_id"), STORE64), signed);
    }

    private JSONObject response(byte[] id, JSONObject data) throws Exception {
        return new JSONObject().put("id", url64(id)).put("rawId", url64(id)).put("type", "public-key")
            .put("authenticatorAttachment", "platform").put("response", data).put("clientExtensionResults", new JSONObject());
    }

    private byte[] authData(int flags) throws Exception {
        return concat(sha256(party.getBytes(StandardCharsets.UTF_8)), new byte[]{(byte)flags, 0, 0, 0, 0});
    }
    private static byte[] cbor(String text) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        return concat(new byte[]{(byte)(0x60 + bytes.length)}, bytes);
    }
    private static byte[] fixed(BigInteger integer) {
        byte[] bytes = integer.toByteArray(), out = new byte[32];
        int n = Math.min(out.length, bytes.length);
        System.arraycopy(bytes, bytes.length - n, out, out.length - n, n);
        Arrays.fill(bytes, (byte) 0);
        return out;
    }
    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (byte[] part : parts) bytes.write(part, 0, part.length);
        return bytes.toByteArray();
    }
    private static byte[] sha256(byte[] input) throws Exception { return MessageDigest.getInstance("SHA-256").digest(input); }
    private static String url64(byte[] input) { return Base64.encodeToString(input, URL64); }
    private static byte[] fromUrl(String value) { return Base64.decode(value, URL64); }
    static String fingerprint(byte[] bytes) {
        StringBuilder text = new StringBuilder();
        for (byte value : bytes) {
            if (text.length() > 0) text.append(':');
            text.append(String.format(Locale.ROOT, "%02X", value & 255));
        }
        return text.toString();
    }
    static boolean trustedBrowser(String pkg, String cert) {
        switch (pkg) {
            case "com.android.chrome": return cert.equals("F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83");
            case "com.brave.browser": return cert.equals("9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC");
            case "org.mozilla.firefox": return cert.equals("A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04");
            case "com.microsoft.emmx": return cert.equals("01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9");
            default: return false;
        }
    }
}
