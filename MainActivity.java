package com.hydra.fireguard;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.ContentValues;
import android.content.Intent;
import android.graphics.drawable.ColorDrawable;
import android.net.Uri;
import android.net.VpnService;
import android.os.Bundle;
import android.os.Environment;
import android.provider.MediaStore;
import android.provider.Settings;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.JsPromptResult;
import android.webkit.JsResult;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.Toast;

import com.wireguard.android.backend.GoBackend;
import com.wireguard.android.backend.Tunnel;
import com.wireguard.config.Config;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class MainActivity extends Activity {

    private static final String SITE = "https://fireguard.110-amirhossein-rezaie.workers.dev/";
    private static final String BG_URL = "https://hydrax379.github.io/FireGuard/bg.jpg";   // served from the app itself (assets/bg.jpg)
    private static final int DNS_PORT = 53;
    private static final int TIMEOUT_MS = 1200;
    private static final int REQ_VPN = 77;
    private static final int COLOR_BG = 0xFF0B0C14;

    private WebView web;

    // ---- VPN (the real WireGuard engine, same one the WireGuard app uses)
    private GoBackend backend;
    private volatile boolean vpnUp = false;
    private String pendingConfig;

    private final Tunnel tunnel = new Tunnel() {
        @Override
        public String getName() {
            return "fireguard";
        }

        @Override
        public void onStateChange(Tunnel.State newState) {
            vpnUp = (newState == Tunnel.State.UP);
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    pushVpnState(vpnUp);
                }
            });
        }
    };

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);

        // dark from the very first frame (no white flash)
        getWindow().setBackgroundDrawable(new ColorDrawable(COLOR_BG));
        getWindow().setStatusBarColor(COLOR_BG);
        getWindow().setNavigationBarColor(COLOR_BG);

        web = new WebView(this);
        web.setBackgroundColor(COLOR_BG);
        web.setLayerType(View.LAYER_TYPE_HARDWARE, null);
        setContentView(web);

        WebView.setWebContentsDebuggingEnabled(false);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setCacheMode(WebSettings.LOAD_DEFAULT);
        settings.setSafeBrowsingEnabled(false);          // we only open our own site; skips a check on every page load
        settings.setOffscreenPreRaster(true);            // pre-draw content outside the screen for smoother scrolling
        settings.setSaveFormData(false);
        settings.setSupportZoom(false);
        settings.setBuiltInZoomControls(false);
        settings.setTextZoom(100);
        settings.setMediaPlaybackRequiresUserGesture(true);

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
            public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
                // the page asks for its background picture on GitHub; hand it over from the APK instantly instead
                if (BG_URL.equals(request.getUrl().toString())) {
                    try {
                        InputStream in = getAssets().open("bg.jpg");
                        WebResourceResponse response = new WebResourceResponse("image/jpeg", null, in);
                        Map<String, String> headers = new HashMap<>();
                        headers.put("Cache-Control", "max-age=31536000");
                        response.setResponseHeaders(headers);
                        return response;
                    } catch (Exception e) {
                        return null;   // asset missing: the normal network request is used
                    }
                }
                return null;
            }

            @Override
            public void onPageFinished(WebView view, String url) {
                pushVpnState(vpnUp);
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
    protected void onPause() {
        CookieManager.getInstance().flush();   // keeps the login after the app is closed
        super.onPause();
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) {
            web.goBack();
        } else {
            super.onBackPressed();
        }
    }

    // ------------------------------------------------------------------ VPN

    private void pushVpnState(boolean on) {
        if (web != null) {
            web.evaluateJavascript("window.__onVpn&&window.__onVpn(" + (on ? "true" : "false") + ")", null);
        }
    }

    private synchronized GoBackend getBackend() {
        if (backend == null) {
            backend = new GoBackend(getApplicationContext());
        }
        return backend;
    }

    /** Asks Android for the VPN permission the first time, then brings the tunnel up with the config text. */
    private void requestVpn(String configText) {
        if (configText == null || configText.trim().isEmpty()) {
            Toast.makeText(this, "No config to connect with", Toast.LENGTH_LONG).show();
            pushVpnState(false);
            return;
        }
        Intent prepare = VpnService.prepare(this);   // non-null the first time: Android asks the user to allow it
        if (prepare != null) {
            pendingConfig = configText;
            try {
                startActivityForResult(prepare, REQ_VPN);
            } catch (Exception e) {
                pushVpnState(false);
            }
        } else {
            tunnelUp(configText);
        }
    }

    /**
     * IncludedApplications lists the apps that use the VPN. Android refuses a package that is not installed,
     * so keep only the installed ones; if none is installed the line is dropped and the VPN applies to all apps.
     */
    private String keepInstalledApps(String configText) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("(?m)^IncludedApplications\\s*=\\s*(.*)$").matcher(configText);
        if (!m.find()) {
            return configText;
        }
        List<String> keep = new ArrayList<>();
        for (String pkg : m.group(1).split(",")) {
            String name = pkg.trim();
            if (name.isEmpty()) {
                continue;
            }
            try {
                getPackageManager().getPackageInfo(name, 0);
                keep.add(name);
            } catch (Exception ignored) {
            }
        }
        if (keep.isEmpty()) {
            Toast.makeText(this, "The game apps are not installed: the VPN will apply to all apps", Toast.LENGTH_LONG).show();
        }
        String line = keep.isEmpty() ? "" : "IncludedApplications = " + String.join(", ", keep);
        return configText.substring(0, m.start()) + line + configText.substring(m.end());
    }

    private void tunnelUp(String rawConfig) {
        final String configText = keepInstalledApps(rawConfig);
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    Config config = Config.parse(new ByteArrayInputStream(configText.getBytes(StandardCharsets.UTF_8)));
                    getBackend().setState(tunnel, Tunnel.State.UP, config);   // applies Address + DNS (v4 and v6) just like the WireGuard app
                    vpnUp = true;
                } catch (final Throwable t) {
                    runOnUiThread(new Runnable() {
                        @Override
                        public void run() {
                            String why = t.getMessage() == null ? t.getClass().getSimpleName() : t.getMessage();
                            Toast.makeText(MainActivity.this, "VPN failed: " + why, Toast.LENGTH_LONG).show();
                        }
                    });
                }
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        pushVpnState(vpnUp);
                    }
                });
            }
        }).start();
    }

    private void tunnelDown() {
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    getBackend().setState(tunnel, Tunnel.State.DOWN, null);
                } catch (Throwable ignored) {
                }
                vpnUp = false;
                runOnUiThread(new Runnable() {
                    @Override
                    public void run() {
                        pushVpnState(false);
                    }
                });
            }
        }).start();
    }

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        if (requestCode == REQ_VPN) {
            if (resultCode == RESULT_OK && pendingConfig != null) {
                tunnelUp(pendingConfig);
            } else {
                Toast.makeText(this, "VPN permission was not granted", Toast.LENGTH_LONG).show();
                pushVpnState(false);
            }
            pendingConfig = null;
            return;
        }
        super.onActivityResult(requestCode, resultCode, data);
    }

    // ------------------------------------------------------------------ bridge for the web page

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

        /** Brings the VPN up with this exact WireGuard config text (or applies it again if already up). */
        @JavascriptInterface
        public void startVpn(final String configText) {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    requestVpn(configText);
                }
            });
        }

        @JavascriptInterface
        public void stopVpn() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    tunnelDown();
                }
            });
        }

        @JavascriptInterface
        public boolean vpnRunning() {
            return vpnUp;
        }

        /** Opens Android's battery-optimisation list so the VPN is not killed in the background. */
        @JavascriptInterface
        public void openBatterySettings() {
            runOnUiThread(new Runnable() {
                @Override
                public void run() {
                    try {
                        startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                    } catch (Exception e) {
                        try {
                            startActivity(new Intent(Settings.ACTION_SETTINGS));
                        } catch (Exception ignored) {
                        }
                    }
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
