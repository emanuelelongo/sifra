package com.sifra.vault;

import android.Manifest;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.hardware.Camera;
import android.os.Bundle;
import android.view.SurfaceHolder;
import android.view.SurfaceView;
import android.view.WindowManager;
import android.widget.Button;
import android.widget.LinearLayout;
import com.google.zxing.BinaryBitmap;
import com.google.zxing.PlanarYUVLuminanceSource;
import com.google.zxing.ReaderException;
import com.google.zxing.common.HybridBinarizer;
import com.google.zxing.qrcode.QRCodeReader;
import java.io.IOException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

@SuppressWarnings("deprecation")
public final class QrScannerActivity extends Activity implements SurfaceHolder.Callback {
    private final ExecutorService decoder = Executors.newSingleThreadExecutor();
    private SurfaceHolder surface;
    private Camera camera;
    private boolean resumed;

    @Override public void onCreate(Bundle state) {
        FlowView.applyAppearance(this, FlowView.selectedTheme(this));
        super.onCreate(state);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        LinearLayout layout = new LinearLayout(this);
        layout.setOrientation(LinearLayout.VERTICAL);
        Button cancel = new Button(this);
        cancel.setText("Cancel");
        cancel.setOnClickListener(v -> finish());
        layout.addView(cancel);
        SurfaceView preview = new SurfaceView(this);
        preview.setContentDescription("Camera preview");
        preview.getHolder().addCallback(this);
        layout.addView(preview, new LinearLayout.LayoutParams(-1, 0, 1));
        FlowView.present(this, layout);
        if (checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.CAMERA}, 1);
        }
    }

    @Override public void onRequestPermissionsResult(int request, String[] permissions, int[] results) {
        super.onRequestPermissionsResult(request, permissions, results);
        if (results.length == 0 || results[0] != PackageManager.PERMISSION_GRANTED) {
            error("Camera access is required to scan a QR code.");
        } else {
            start();
        }
    }

    @Override protected void onResume() {
        super.onResume();
        resumed = true;
        start();
    }

    @Override protected void onPause() {
        resumed = false;
        stop();
        super.onPause();
    }

    @Override protected void onDestroy() {
        decoder.shutdownNow();
        super.onDestroy();
    }

    @Override public void surfaceCreated(SurfaceHolder holder) { surface = holder; start(); }
    @Override public void surfaceChanged(SurfaceHolder holder, int format, int width, int height) {}
    @Override public void surfaceDestroyed(SurfaceHolder holder) { surface = null; stop(); }

    private void start() {
        if (!resumed || isFinishing() || surface == null || camera != null ||
            checkSelfPermission(Manifest.permission.CAMERA) != PackageManager.PERMISSION_GRANTED) return;
        try {
            Camera.CameraInfo info = new Camera.CameraInfo();
            int id = 0;
            while (id < Camera.getNumberOfCameras()) {
                Camera.getCameraInfo(id, info);
                if (info.facing == Camera.CameraInfo.CAMERA_FACING_BACK) break;
                id++;
            }
            if (id == Camera.getNumberOfCameras()) throw new IOException("No rear camera is available.");
            camera = Camera.open(id);
            Camera.Parameters params = camera.getParameters();
            if (params.getSupportedFocusModes().contains(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE)) {
                params.setFocusMode(Camera.Parameters.FOCUS_MODE_CONTINUOUS_PICTURE);
            }
            params.setPreviewFormat(android.graphics.ImageFormat.NV21);
            camera.setParameters(params);
            camera.setDisplayOrientation(info.orientation);
            camera.setPreviewDisplay(surface);
            camera.startPreview();
            queueFrame();
        } catch (IOException | RuntimeException error) {
            stop();
            error("Could not open the camera.");
        }
    }

    private void queueFrame() {
        Camera current = camera;
        if (current == null) return;
        Camera.Size size = current.getParameters().getPreviewSize();
        String prefix = getIntent().getStringExtra("prefix");
        current.setOneShotPreviewCallback((pixels, source) -> {
            if (pixels == null || camera != source) return;
            decoder.execute(() -> {
                String found = null;
                try {
                    PlanarYUVLuminanceSource data = new PlanarYUVLuminanceSource(
                        pixels, size.width, size.height, 0, 0, size.width, size.height, false);
                    found = new QRCodeReader().decode(new BinaryBitmap(new HybridBinarizer(data))).getText();
                } catch (ReaderException ignored) {
                    // The viewfinder keeps scanning until a matching QR code is visible.
                }
                String code = found;
                runOnUiThread(() -> {
                    if (camera != source) return;
                    if (code != null && prefix != null && code.startsWith(prefix)) {
                        setResult(RESULT_OK, new Intent().putExtra("code", code));
                        finish();
                    } else {
                        queueFrame();
                    }
                });
            });
        });
    }

    private void stop() {
        Camera old = camera;
        camera = null;
        if (old != null) {
            old.setPreviewCallback(null);
            old.release();
        }
    }

    private void error(String message) {
        new AlertDialog.Builder(this).setCancelable(false).setMessage(message).setPositiveButton("OK", (d, which) -> finish()).show();
    }
}
