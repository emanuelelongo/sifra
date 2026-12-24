package com.sifra.vault;

import android.content.ContentProvider;
import android.content.ContentValues;
import android.content.Context;
import android.database.Cursor;
import android.database.MatrixCursor;
import android.graphics.Bitmap;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.provider.OpenableColumns;
import java.io.File;
import java.io.FileNotFoundException;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;

public final class QrImageProvider extends ContentProvider {
    private static final long SHARE_LIFETIME_MS = 10 * 60 * 1000;
    private static final ConcurrentHashMap<String, byte[]> pdfs = new ConcurrentHashMap<>();

    static Uri create(Context context, Bitmap bitmap) throws IOException {
        File directory = new File(context.getCacheDir(), "shared-qr");
        if (!directory.exists() && !directory.mkdirs()) throw new IOException("Could not create the QR image.");
        File[] old = directory.listFiles();
        if (old != null) {
            long cutoff = System.currentTimeMillis() - SHARE_LIFETIME_MS;
            for (File file : old) if (file.lastModified() < cutoff) file.delete();
        }
        String id = UUID.randomUUID().toString();
        File file = new File(directory, id + ".png");
        try (FileOutputStream stream = new FileOutputStream(file)) {
            if (!bitmap.compress(Bitmap.CompressFormat.PNG, 100, stream)) throw new IOException("Could not create the QR image.");
        }
        return new Uri.Builder().scheme("content").authority(context.getPackageName() + ".qr")
            .appendPath(id).appendPath("Sifra QR.png").build();
    }

    static Uri createPdf(Context context, byte[] pdf) {
        String id = UUID.randomUUID().toString();
        pdfs.put(id, pdf);
        new Handler(Looper.getMainLooper()).postDelayed(() -> pdfs.remove(id), SHARE_LIFETIME_MS);
        return new Uri.Builder().scheme("content").authority(context.getPackageName() + ".qr")
            .appendPath(id).appendPath(RecoveryWordsPdf.FILENAME).build();
    }

    private String itemId(Uri uri) throws FileNotFoundException {
        if (uri.getPathSegments().size() != 2 || !uri.getPathSegments().get(0).matches("[0-9a-f-]{36}")) {
            throw new FileNotFoundException();
        }
        return uri.getPathSegments().get(0);
    }

    private File file(Uri uri) throws FileNotFoundException {
        File file = new File(new File(getContext().getCacheDir(), "shared-qr"), itemId(uri) + ".png");
        if (!file.isFile()) throw new FileNotFoundException();
        return file;
    }

    private byte[] pdf(Uri uri) throws FileNotFoundException {
        byte[] pdf = pdfs.get(itemId(uri));
        if (pdf == null) throw new FileNotFoundException();
        return pdf;
    }

    @Override public boolean onCreate() { return true; }
    @Override public String getType(Uri uri) {
        return RecoveryWordsPdf.FILENAME.equals(uri.getLastPathSegment()) ? "application/pdf" : "image/png";
    }

    @Override public ParcelFileDescriptor openFile(Uri uri, String mode) throws FileNotFoundException {
        if (!"r".equals(mode)) throw new FileNotFoundException();
        if (RecoveryWordsPdf.FILENAME.equals(uri.getLastPathSegment())) {
            return openPipeHelper(uri, "application/pdf", null, pdf(uri), (output, item, mime, opts, bytes) -> {
                try (ParcelFileDescriptor.AutoCloseOutputStream stream = new ParcelFileDescriptor.AutoCloseOutputStream(output)) {
                    stream.write(bytes);
                } catch (IOException ignored) {} // The receiving app can close its end of the pipe.
            });
        }
        return ParcelFileDescriptor.open(file(uri), ParcelFileDescriptor.MODE_READ_ONLY);
    }

    @Override public Cursor query(Uri uri, String[] projection, String selection, String[] args, String order) {
        try {
            boolean isPdf = RecoveryWordsPdf.FILENAME.equals(uri.getLastPathSegment());
            long size = isPdf ? pdf(uri).length : file(uri).length();
            String name = isPdf ? RecoveryWordsPdf.FILENAME : "Sifra QR.png";
            String[] columns = projection == null ? new String[]{OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE} : projection;
            MatrixCursor cursor = new MatrixCursor(columns);
            MatrixCursor.RowBuilder row = cursor.newRow();
            for (String column : columns) row.add(OpenableColumns.SIZE.equals(column) ? size :
                OpenableColumns.DISPLAY_NAME.equals(column) ? name : null);
            return cursor;
        } catch (FileNotFoundException error) { return null; }
    }

    @Override public Uri insert(Uri uri, ContentValues values) { throw new UnsupportedOperationException(); }
    @Override public int update(Uri uri, ContentValues values, String selection, String[] args) { throw new UnsupportedOperationException(); }
    @Override public int delete(Uri uri, String selection, String[] args) { throw new UnsupportedOperationException(); }
}
