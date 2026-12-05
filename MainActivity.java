package com.hydra.fireguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.Toast;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class MainActivity extends Activity {

    private static final String SITE = "https://fireguard.110-amirhossein-rezaie.workers.dev/";
    private static final int DNS_PORT = 53;
    private static final int TIMEOUT_MS = 1500;

    private WebView web;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        web = new WebView(this);
        setContentView(web);

        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);

        CookieManager cookies = CookieManager.getInstance();
        cookies.setAcceptCookie(true);
        cookies.setAcceptThirdPartyCookies(web, false);

        web.addJavascriptInterface(new Bridge(), "AndroidPing");

        web.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                Uri target = request.getUrl();
                String siteHost = Uri.parse(SITE).getHost();
                if (siteHost != null && siteHost.equalsIgnoreCase(target.getHost())) {
                    return false;
                }
                try {
                    startActivity(new Intent(Intent.ACTION_VIEW, target));
                } catch (Exception ignored) {
                }
                return true;
            }

            @Override
            public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
                if (request.isForMainFrame()) {
                    String html = "<body style='background:#0b0c14;color:#e7e8f5;font-family:sans-serif;"
                            + "text-align:center;padding-top:30vh'><h3>Could not connect</h3>"
                            + "<p>Check your internet and reopen the app.</p></body>";
                    view.loadDataWithBaseURL(null, html, "text/html", "UTF-8", null);
                }
            }
        });

        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsAlert(WebView view, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton(android.R.string.ok, (d, w) -> result.confirm())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }

            @Override
            public boolean onJsConfirm(WebView view, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setPositiveButton(android.R.string.ok, (d, w) -> result.confirm())
                        .setNegativeButton(android.R.string.cancel, (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }

            @Override
            public boolean onJsPrompt(WebView view, String url, String message, String defaultValue,
                                      final JsPromptResult result) {
                final EditText input = new EditText(MainActivity.this);
                if (defaultValue != null) {
                    input.setText(defaultValue);
                }
                new AlertDialog.Builder(MainActivity.this)
                        .setMessage(message)
                        .setView(input)
                        .setPositiveButton(android.R.string.ok, (d, w) -> result.confirm(input.getText().toString()))
                        .setNegativeButton(android.R.string.cancel, (d, w) -> result.cancel())
                        .setOnCancelListener(d -> result.cancel())
                        .show();
                return true;
            }
        });

        web.loadUrl(SITE);
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
        } else {
            super.onBackPressed();
        }
    }

    /** Methods the web page can call (window.AndroidPing.*). */
    private class Bridge {

        /** Tests TCP connect time to port 53 for each address, from this phone. */
        @JavascriptInterface
        public void measure(final String addressesJson) {
            new Thread(new Runnable() {
                @Override
                public void run() {
                    final String out = runPing(addressesJson);
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            web.evaluateJavascript("window.__onPing(" + JSONObject.quote(out) + ")", null);
                        }
                    });
                }
            }).start();
        }

        /** Asks for a file name, then saves the config as NAME.conf in Downloads. */
        @JavascriptInterface
        public void saveConfig(final String content) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    final EditText input = new EditText(MainActivity.this);
                    input.setText("FireGuard_" + (1000 + new java.util.Random().nextInt(9000)));
                    input.setSelectAllOnFocus(true);
                    new AlertDialog.Builder(MainActivity.this)
                            .setTitle("File name (without extension)")
                            .setView(input)
                            .setPositiveButton("Save", (d, w) -> doSave(input.getText().toString(), content))
                            .setNegativeButton(android.R.string.cancel, null)
                            .show();
                }
            });
        }
    }

    private String runPing(String addressesJson) {
        JSONArray out = new JSONArray();
        try {
            JSONArray arr = new JSONArray(addressesJson);
            int n = Math.min(arr.length(), 40);
            ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, n));
            List<String> addresses = new ArrayList<>();
            List<Future<Double>> futures = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                final String address = arr.getString(i);
                addresses.add(address);
                futures.add(pool.submit(new Callable<Double>() {
                    @Override
                    public Double call() {
                        return connectMs(address);
                    }
                }));
            }
            for (int i = 0; i < n; i++) {
                JSONObject item = new JSONObject();
                item.put("address", addresses.get(i));
                Double ms = null;
                try {
                    ms = futures.get(i).get();
                } catch (Exception ignored) {
                }
                if (ms == null) {
                    item.put("ms", JSONObject.NULL);
                } else {
                    item.put("ms", ms.doubleValue());
                }
                out.put(item);
            }
            pool.shutdown();
        } catch (Exception ignored) {
        }
        return out.toString();
    }

    /** Milliseconds (1 decimal) to open a TCP connection to address:53, or null if unreachable. */
    private Double connectMs(String address) {
        if (!address.matches("[0-9a-fA-F:.]{2,45}")) {
            return null;
        }
        Socket socket = new Socket();
        try {
            long start = System.nanoTime();
            socket.connect(new InetSocketAddress(InetAddress.getByName(address), DNS_PORT), TIMEOUT_MS);
            return Math.round((System.nanoTime() - start) / 100000.0) / 10.0;
        } catch (Exception e) {
            return null;
        } finally {
            try {
                socket.close();
            } catch (Exception ignored) {
            }
        }
    }

    private void doSave(String raw, String content) {
        String base = raw.trim().replaceAll("(?i)\\.conf$", "").replaceAll("[^A-Za-z0-9_=+.-]", "");
        if (base.length() > 15) {
            base = base.substring(0, 15);
        }
        if (base.isEmpty()) {
            base = "fireguard";
        }
        String name = base + ".conf";
        try {
            ContentValues values = new ContentValues();
            values.put(MediaStore.Downloads.DISPLAY_NAME, name);
            values.put(MediaStore.Downloads.MIME_TYPE, "application/octet-stream");
            values.put(MediaStore.Downloads.RELATIVE_PATH, Environment.DIRECTORY_DOWNLOADS);
            Uri uri = getContentResolver().insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values);
            if (uri == null) {
                throw new Exception("insert failed");
            }
            try (OutputStream out = getContentResolver().openOutputStream(uri)) {
                out.write((content + "\n").getBytes("UTF-8"));
            }
            Toast.makeText(this, "Saved " + name + " in Downloads", Toast.LENGTH_LONG).show();
        } catch (Exception e) {
            Toast.makeText(this, "Could not save the file", Toast.LENGTH_LONG).show();
        }
    }
}
