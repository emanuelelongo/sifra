package com.sifra.vault;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import org.json.JSONObject;

final class Core {
    static { System.loadLibrary("sifra_android"); }

    private static native byte[] call(long session, long destination, String op, byte[] a, byte[] b, byte[] c, byte[] d);
    private static native long open(byte[] path, byte[] password, byte[] words);
    private static native long openWithKey(byte[] path, byte[] key, byte[] recovery);
    private static native byte[] cloud(long session, long pair, byte[] operation, byte[] request, CloudBrowser browser);
    interface CloudBrowser { boolean open(String url); }
    static native void close(long session);
    static native long cloneSession(long session);
    private static native byte[] emptyTrashResult(long session, int readable, int unreadable);

    static void emptyTrash(long session, int readable, int unreadable) throws Exception {
        byte[] response = emptyTrashResult(session, readable, unreadable);
        if (response == null) throw new IOException("Could not empty Trash.");
        checked(new String(response, StandardCharsets.UTF_8));
    }

    static JSONObject cloud(String operation, JSONObject request, CloudBrowser browser) throws Exception {
        return cloud(0, operation, request, browser);
    }

    static JSONObject cloud(long session, String operation, JSONObject request, CloudBrowser browser) throws Exception {
        return cloud(session, 0, operation, request, browser);
    }

    static JSONObject cloud(long session, long pair, String operation, JSONObject request, CloudBrowser browser) throws Exception {
        byte[] arguments = encode(request.toString());
        byte[] output = null;
        try {
            output = cloud(session, pair, encode(operation), arguments, browser);
            return (JSONObject) checked(new String(output, StandardCharsets.UTF_8));
        } finally {
            Arrays.fill(arguments, (byte) 0);
            if (output != null) Arrays.fill(output, (byte) 0);
        }
    }

    static long unlock(String path, byte[] key) throws IOException {
        return unlock(path, key, null);
    }

    static long unlock(String path, byte[] key, String words) throws IOException {
        long session = openWithKey(encode(path), key, words == null ? null : encode(words));
        if (session == 0) throw lastError();
        return session;
    }

    static boolean deviceMode() throws Exception {
        return !((JSONObject) run(0, "archiveState")).isNull("deviceID");
    }

    static String keyText(byte[] key) {
        return android.util.Base64.encodeToString(key, android.util.Base64.NO_WRAP);
    }
    private static native long pairStart(byte[] path, long now, boolean xwing);
    static native void pairFree(long pair);
    private static native long pairAccept(long pair, byte[] path, byte[] reply, byte[] password, byte[] key, long now);

    static long beginPairing(String path, boolean xwing) throws IOException {
        long result = pairStart(encode(path), android.os.SystemClock.elapsedRealtime(), xwing);
        if (result == 0) throw lastError();
        return result;
    }

    static String pairingRequest(long pair) {
        return request(0, pair, "pairRequest");
    }

    static void acceptPairing(long pair, String path, String reply, String password) throws IOException {
        acceptPairing(pair, path, reply, password, null);
    }

    static void acceptPairing(long pair, String path, String reply, String password, byte[] key) throws IOException {
        if (password.indexOf(0) >= 0) throw new IOException("Invalid password.");
        byte[] secret = encode(password);
        try {
            long session = pairAccept(pair, encode(path), encode(reply), secret, key, android.os.SystemClock.elapsedRealtime());
            if (session == 0) throw lastError();
            close(session);
        } finally {
            Arrays.fill(secret, (byte)0);
        }
    }

    private static IOException lastError() {
        return new IOException(request(0, 0, "error"));
    }

    static Object run(long session, String op, String... inputs) throws Exception {
        return checked(request(session, 0, op, inputs));
    }

    static void move(long source, long destination, String id) throws Exception {
        checked(request(source, destination, "move", id));
    }

    static void moveEntries(long source, long destination, org.json.JSONArray ids) throws Exception {
        checked(request(source, destination, "moveEntries", ids.toString()));
    }

    private static Object checked(String response) throws Exception {
        JSONObject result = new JSONObject(response);
        if (!result.getBoolean("ok")) throw new IOException(result.getString("error"));
        return result.opt("data");
    }

    static long unlock(String path, String password, String words) throws IOException {
        byte[] secret = encode(password), recovery = encode(words);
        try {
            if (password.indexOf(0) >= 0 || words.indexOf(0) >= 0) throw new IOException("Invalid input.");
            long session = open(encode(path), secret, recovery);
            if (session == 0) throw new IOException(request(0, 0, "error"));
            return session;
        } finally {
            Arrays.fill(secret, (byte) 0);
            Arrays.fill(recovery, (byte) 0);
        }
    }

    private static String request(long session, long destination, String op, String... inputs) {
        byte[][] values = new byte[4][];
        for (int i = 0; i < inputs.length; i++) values[i] = encode(inputs[i]);
        byte[] output = null;
        try {
            output = call(session, destination, op, values[0], values[1], values[2], values[3]);
            return new String(output, StandardCharsets.UTF_8);
        } finally {
            for (byte[] value : values) if (value != null) Arrays.fill(value, (byte) 0);
            if (output != null) Arrays.fill(output, (byte) 0);
        }
    }

    private static byte[] encode(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }
}
