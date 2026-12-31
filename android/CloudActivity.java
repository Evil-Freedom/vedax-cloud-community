package app.vedax.community;

import android.app.Activity;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.view.ViewGroup;
import android.widget.*;
import android.webkit.*;
import java.io.ByteArrayInputStream;
import java.util.Collections;

/** Cloud WebView 宿主。无原生 JS 桥，不接收第三方深链和文件。 */
public final class CloudActivity extends Activity {
    private WebView web;
    private Origin selected;
    private LinearLayout frame;

    private static WebResourceResponse deny() {
        return new WebResourceResponse("text/plain","UTF-8",403,"Forbidden",Collections.emptyMap(),
                                      new ByteArrayInputStream(new byte[0]));
    }

    private final class Client extends WebViewClient {
        @Override public WebResourceResponse shouldInterceptRequest(WebView view, WebResourceRequest request) {
            Uri url = request.getUrl();
            return selected.accepts(url.toString()) ? null : deny();
        }
        @Override public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
            return !selected.accepts(request.getUrl().toString());
        }
        @Override public void onReceivedError(WebView view, WebResourceRequest request, WebResourceError error) {
            if (request.isForMainFrame()) {
                Toast.makeText(CloudActivity.this, "连接失败，请核对地址和证书", Toast.LENGTH_LONG).show();
            }
        }
    }

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        getWindow().getDecorView().setSystemUiVisibility(View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR
                |View.SYSTEM_UI_FLAG_LIGHT_NAVIGATION_BAR);
        frame = new LinearLayout(this);
        frame.setOrientation(LinearLayout.VERTICAL);
        frame.setOnApplyWindowInsetsListener((v, i) -> {
            v.setPadding(i.getSystemWindowInsetLeft(),i.getSystemWindowInsetTop(),
                         i.getSystemWindowInsetRight(),i.getSystemWindowInsetBottom());
            return i;
        });
        setContentView(frame);
        connect();
    }

    private void connect() {
        frame.removeAllViews();
        if (web != null) { web.stopLoading(); web.destroy(); web = null; }
        TextView title = new TextView(this);
        title.setText("VedaX Cloud  ·  连接实例");
        title.setTextSize(22);
        int pad = Math.round(getResources().getDisplayMetrics().density * 20);
        title.setPadding(pad, pad * 2, pad, pad);
        frame.addView(title);
        EditText entry = new EditText(this);
        entry.setSingleLine(true);
        entry.setInputType(android.text.InputType.TYPE_CLASS_TEXT | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        entry.setHint("https://ops.example.invalid");
        if (selected != null) entry.setText(selected.toString());
        frame.addView(entry);
        Button go = new Button(this);
        go.setText("连接我的 HTTPS 站点");
        go.setOnClickListener(v -> {
            try {
                selected = new Origin(entry.getText().toString().trim());
                go.setEnabled(false);
                CookieManager.getInstance().removeAllCookies(ignored -> {
                    if (!isFinishing() && !isDestroyed()) show();
                });
            } catch (IllegalArgumentException e) {
                entry.setError("请使用小写 HTTPS 域名，省略路径和默认端口");
            }
        });
        frame.addView(go);
    }

    private void show() {
        frame.removeAllViews();
        Button host = new Button(this);
        host.setText(selected.toString() + "  ·  切换");
        host.setAllCaps(false);
        host.setOnClickListener(v -> connect());
        frame.addView(host);
        web = new WebView(this);
        web.setBackgroundColor(0xfff3f5fa);
        WebSettings s = web.getSettings();
        s.setAllowContentAccess(false);
        s.setAllowFileAccess(false);
        s.setAllowFileAccessFromFileURLs(false);
        s.setAllowUniversalAccessFromFileURLs(false);
        s.setMixedContentMode(WebSettings.MIXED_CONTENT_NEVER_ALLOW);
        s.setJavaScriptCanOpenWindowsAutomatically(false);
        s.setDomStorageEnabled(false);
        s.setGeolocationEnabled(false);
        s.setJavaScriptEnabled(true);
        s.setCacheMode(WebSettings.LOAD_NO_CACHE);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, false);
        web.setWebViewClient(new Client());
        web.setWebChromeClient(new WebChromeClient(){
            @Override public void onPermissionRequest(PermissionRequest r){r.deny();}
            @Override public boolean onShowFileChooser(WebView v, ValueCallback<Uri[]> cb, FileChooserParams params) {
                cb.onReceiveValue(null);
                return true;
            }
        });
        frame.addView(web, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1));
        web.loadUrl(selected.toString() + "/");
    }

    @Override public void onBackPressed() {
        if (web == null) { finish(); return; }
        if (web.canGoBack()) web.goBack(); else connect();
    }

    @Override protected void onDestroy() {
        if (web != null) web.destroy();
        super.onDestroy();
    }
}
