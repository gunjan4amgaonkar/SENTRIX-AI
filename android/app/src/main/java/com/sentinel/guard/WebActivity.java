package com.sentinel.guard;

import android.app.Activity;
import android.content.Intent;
import android.graphics.Color;
import android.net.Uri;
import android.os.Bundle;
import android.webkit.ValueCallback;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.net.URLEncoder;

/** Shows the full Sentinel web app. A warning notification opens it with the message already filled in and analysed (?text=...). */
public class WebActivity extends Activity {
    private static final int REQ_FILE = 71;
    private WebView web; private ValueCallback<Uri[]> chooser;

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setStatusBarColor(Color.parseColor("#0a1022")); getWindow().setNavigationBarColor(Color.parseColor("#0a1022"));
        web = new WebView(this); web.setBackgroundColor(Color.parseColor("#070b18")); setContentView(web);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true); s.setDomStorageEnabled(true); s.setAllowFileAccess(false); s.setAllowContentAccess(false);
        s.setUserAgentString(s.getUserAgentString() + " SentinelGuard/1");
        final String host = Uri.parse(BuildConfig.BASE_URL).getHost();
        web.setWebViewClient(new WebViewClient() {
            @Override public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest r) {
                Uri u = r.getUrl();
                if ("tel".equals(u.getScheme())) { startActivity(new Intent(Intent.ACTION_DIAL, u)); return true; } // "Call 1930" in the emergency screen
                return !(host != null && host.equals(u.getHost()) && "https".equals(u.getScheme())); // never leave the app's own site
            }
        });
        web.setWebChromeClient(new WebChromeClient() {
            @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams p) { // "Upload screenshot"
                if (chooser != null) chooser.onReceiveValue(null); chooser = cb;
                try { startActivityForResult(p.createIntent(), REQ_FILE); } catch (Exception e) { chooser = null; return false; }
                return true;
            }
        });
        load(getIntent());
    }

    private void load(Intent i) {
        String text = i == null ? null : i.getStringExtra("text"); String url = BuildConfig.BASE_URL;
        if (text != null && !text.isEmpty()) { try { url += "?text=" + URLEncoder.encode(text.length() > 4000 ? text.substring(0, 4000) : text, "UTF-8"); } catch (Exception ignored) { } }
        web.loadUrl(url);
    }
    @Override protected void onNewIntent(Intent i) { super.onNewIntent(i); setIntent(i); load(i); }
    @Override protected void onActivityResult(int req, int res, Intent data) {
        if (req == REQ_FILE && chooser != null) { chooser.onReceiveValue(WebChromeClient.FileChooserParams.parseResult(res, data)); chooser = null; }
        else super.onActivityResult(req, res, data);
    }
    @Override public void onBackPressed() { if (web != null && web.canGoBack()) web.goBack(); else super.onBackPressed(); }
    @Override protected void onDestroy() { if (web != null) { web.destroy(); web = null; } super.onDestroy(); }
}
