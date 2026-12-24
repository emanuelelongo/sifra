package com.sifra.vault;

import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.Rect;
import android.graphics.pdf.PdfDocument;
import java.io.OutputStream;
import org.json.JSONObject;

final class RecoveryWordsPdf {
    static final String FILENAME = "Sifra Recovery Words.pdf";

    static String cloudLocation(JSONObject config) {
        switch (config.optString("provider")) {
            case "dropbox":
                return config.isNull("dropbox_folder") ? "Dropbox app folder" : "Dropbox" + config.optString("dropbox_folder");
            case "s3":
                JSONObject s3 = config.optJSONObject("s3");
                if (s3 == null) return "S3-compatible storage";
                String key = s3.optString("key").replaceAll("^/+|/+$", "");
                String path = s3.optString("bucket") + (key.isEmpty() ? "" : "/" + key);
                return "S3-compatible / " + path + " (" + s3.optString("region") + ")";
            default:
                return null;
        }
    }

    static void write(OutputStream output, String words, String vaultDetail, String location) throws Exception {
        PdfDocument pdf = new PdfDocument();
        try {
            PdfDocument.Page page = pdf.startPage(new PdfDocument.PageInfo.Builder(595, 842, 1).create());
            Canvas canvas = page.getCanvas();
            Paint ink = new Paint(Paint.ANTI_ALIAS_FLAG);
            ink.setTextSize(25);
            canvas.drawText("Sifra Recovery Words", 48, 60, ink);
            ink.setTextSize(13);
            canvas.drawText("The PDF is unencrypted. Store it somewhere safe.", 48, 88, ink);
            canvas.drawText(vaultDetail, 48, 110, ink);
            if (location != null) canvas.drawText("Cloud location  " + location, 48, 132, ink);
            canvas.drawBitmap(PairingActivity.bitmap("sifra:recovery:1:" + words), null,
                new Rect(320, 160, 530, 370), null);
            String[] parts = words.split("\\s+");
            ink.setTextSize(16);
            for (int i = 0; i < parts.length; i++) canvas.drawText((i + 1) + ". " + parts[i], 48 + (i / 12) * 128, 177 + (i % 12) * 27, ink);
            pdf.finishPage(page);
            pdf.writeTo(output);
        } finally { pdf.close(); }
    }
}
