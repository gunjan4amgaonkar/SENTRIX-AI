package com.sentinel.guard;

import android.Manifest;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.drawable.GradientDrawable;
import android.os.Build;
import android.net.Uri;
import android.os.Bundle;
import android.os.PowerManager;
import android.provider.Settings;
import android.service.notification.NotificationListenerService;
import android.text.format.DateUtils;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.util.List;

/** Home screen of the Auto-Guard app: turn the guard on, see what was flagged, open the full Sentinel app. */
public class GuardActivity extends Activity {
    private static final int BG = Color.parseColor("#070b18"), PANEL = Color.parseColor("#0e1530"), TEXT = Color.parseColor("#eef1ff"), MUTED = Color.parseColor("#9aa6d6");
    private LinearLayout root; private TextView status, stats; private LinearLayout list, steps;

    private int dp(int v) { return Math.round(v * getResources().getDisplayMetrics().density); }
    private GradientDrawable round(int color, int radiusDp) { GradientDrawable g = new GradientDrawable(); g.setColor(color); g.setCornerRadius(dp(radiusDp)); return g; }
    private TextView text(String s, int sp, int color, boolean bold) { TextView t = new TextView(this); t.setText(s); t.setTextSize(sp); t.setTextColor(color); if (bold) t.setTypeface(t.getTypeface(), android.graphics.Typeface.BOLD); return t; }
    private Button button(String s, int color) {
        Button b = new Button(this); b.setText(s); b.setAllCaps(false); b.setTextColor(Color.WHITE); b.setTextSize(15); b.setBackground(round(color, 12));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(48)); lp.topMargin = dp(10); b.setLayoutParams(lp); return b;
    }

    @Override protected void onCreate(Bundle b) {
        super.onCreate(b);
        getWindow().setStatusBarColor(BG); getWindow().setNavigationBarColor(BG);
        ScrollView sv = new ScrollView(this); sv.setBackgroundColor(BG);
        root = new LinearLayout(this); root.setOrientation(LinearLayout.VERTICAL); root.setPadding(dp(20), dp(28), dp(20), dp(28)); sv.addView(root); setContentView(sv);

        LinearLayout head = new LinearLayout(this); head.setGravity(Gravity.CENTER_VERTICAL);
        ImageView logo = new ImageView(this); logo.setImageResource(R.mipmap.ic_launcher); head.addView(logo, new LinearLayout.LayoutParams(dp(48), dp(48)));
        LinearLayout names = new LinearLayout(this); names.setOrientation(LinearLayout.VERTICAL); names.setPadding(dp(12), 0, 0, 0);
        names.addView(text("SENTINEL Auto-Guard", 20, TEXT, true)); names.addView(text("Scam warnings before you tap", 13, MUTED, false)); head.addView(names);
        root.addView(head);

        status = text("", 16, TEXT, true); status.setPadding(dp(16), dp(14), dp(16), dp(14)); status.setBackground(round(PANEL, 14));
        LinearLayout.LayoutParams sl = new LinearLayout.LayoutParams(-1, -2); sl.topMargin = dp(20); root.addView(status, sl);
        stats = text("", 13, MUTED, false); stats.setPadding(dp(4), dp(8), 0, 0); root.addView(stats);

        steps = new LinearLayout(this); steps.setOrientation(LinearLayout.VERTICAL); root.addView(steps);
        Button open = button("Open Sentinel (analyze a message)", Color.parseColor("#1b2550")); root.addView(open);
        open.setOnClickListener(v -> startActivity(new Intent(this, WebActivity.class)));
        Button test = button("Send a test scam alert", Color.parseColor("#1b2550")); root.addView(test);
        test.setOnClickListener(v -> {
            boolean ok = Guard.handle(this, "demo", "MSEDCL (demo)", "MSEDCL ALERT: Your electricity connection will be disconnected tonight 9:30 PM due to unpaid bill Rs.3,420. Pay immediately to billdesk.mseb01@okaxis or call +91 90000 11001. Update: http://msedcl-bill-update.xyz/pay-now");
            if (!ok) status.setText("Test alert could not be raised");
            refresh();
        });

        TextView note = text("Privacy: messages are checked on this phone. Safe messages are never saved. Nothing is uploaded unless you tap a warning to open the full analysis.", 12, MUTED, false);
        note.setPadding(dp(4), dp(14), dp(4), dp(6)); root.addView(note);
        root.addView(text("Flagged messages", 16, TEXT, true));
        list = new LinearLayout(this); list.setOrientation(LinearLayout.VERTICAL); root.addView(list);
        Button clear = button("Clear list", Color.parseColor("#2a1220")); root.addView(clear);
        clear.setOnClickListener(v -> { Store.clear(this); refresh(); });

        Guard.ensureChannel(this);
    }

    private boolean guardOn() {
        String s = Settings.Secure.getString(getContentResolver(), "enabled_notification_listeners");
        return s != null && s.contains(getPackageName());
    }

    private boolean notifAllowed() { return Build.VERSION.SDK_INT < 33 || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED; }
    private boolean batteryFree() { PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE); return pm == null || pm.isIgnoringBatteryOptimizations(getPackageName()); }
    private void safeStart(Intent i, Intent fallback) { try { startActivity(i); } catch (Exception e) { try { startActivity(fallback); } catch (Exception ignored) { } } }
    private Intent appInfo() { return new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName())); }

    @Override public void onRequestPermissionsResult(int code, String[] perms, int[] res) { super.onRequestPermissionsResult(code, perms, res); refresh(); }

    /** One row of the setup wizard. The first row that is not done is the "current" one and shows its button. */
    private void step(int n, String title, String desc, boolean done, boolean current, String btn, Runnable action) {
        LinearLayout row = new LinearLayout(this); row.setOrientation(LinearLayout.HORIZONTAL); row.setPadding(dp(14), dp(12), dp(14), dp(12));
        GradientDrawable bg = round(PANEL, 12); if (current) bg.setStroke(dp(2), Color.parseColor("#5b6cff")); row.setBackground(bg);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2); lp.topMargin = dp(8); row.setLayoutParams(lp);
        TextView num = text(done ? "\u2713" : String.valueOf(n), 13, done ? Color.parseColor("#34d399") : (current ? Color.WHITE : MUTED), true);
        num.setGravity(Gravity.CENTER); num.setBackground(round(done ? Color.parseColor("#0f3a2c") : (current ? Color.parseColor("#5b6cff") : Color.parseColor("#1b2550")), 14));
        row.addView(num, new LinearLayout.LayoutParams(dp(28), dp(28)));
        LinearLayout col = new LinearLayout(this); col.setOrientation(LinearLayout.VERTICAL); col.setPadding(dp(12), 0, 0, 0);
        col.addView(text(title, 15, TEXT, true)); TextView d = text(desc, 12, MUTED, false); d.setPadding(0, dp(2), 0, 0); col.addView(d);
        if (current && action != null) { Button b = button(btn, Color.parseColor("#5b6cff")); b.setOnClickListener(v -> action.run()); col.addView(b); }
        row.addView(col, new LinearLayout.LayoutParams(0, -2, 1f));
        steps.addView(row);
    }

    private void buildSteps() {
        steps.removeAllViews();
        boolean on = guardOn(), restricted = Build.VERSION.SDK_INT >= 33;
        boolean s1 = notifAllowed(), s2 = on || !restricted, s3 = on, s4 = batteryFree();
        // current = first step that is not done
        int cur = !s1 ? 1 : !s2 ? 2 : !s3 ? 3 : !s4 ? 4 : 0;
        step(1, "Allow notifications", s1 ? "Done. Warnings can now appear." : "So Sentinel can show you a warning.", s1, cur == 1, "Allow notifications",
            () -> { if (Build.VERSION.SDK_INT >= 33) requestPermissions(new String[]{Manifest.permission.POST_NOTIFICATIONS}, 1); });
        if (restricted) step(2, "Unlock restricted settings", s2 ? "Done." : "Android blocks apps installed outside Play Store. Tap below, then the three dots (top right), then \"Allow restricted settings\".", s2, cur == 2, "Open app settings",
            () -> safeStart(appInfo(), new Intent(Settings.ACTION_SETTINGS)));
        step(3, "Allow notification access", s3 ? "Done. Sentinel is watching new messages." : "Switch on Sentinel Guard in the list. If it is greyed out, do the unlock step first.", s3, cur == 3, "Open notification access",
            () -> safeStart(new Intent(Settings.ACTION_NOTIFICATION_LISTENER_SETTINGS), appInfo()));
        step(4, "Keep it running", s4 ? "Done. The phone will not stop Sentinel." : "Set battery to Unrestricted or Not optimized so the phone does not stop it.", s4, cur == 4, "Open battery settings",
            () -> safeStart(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS), appInfo()));
    }

    @Override protected void onResume() {
        super.onResume();
        if (guardOn()) { try { NotificationListenerService.requestRebind(new ComponentName(this, GuardService.class)); } catch (Exception ignored) { } }
        refresh();
    }

    private void refresh() {
        boolean on = guardOn();
        status.setText(on ? "\u25CF Auto-Guard is ON\nWatching new SMS and WhatsApp messages" : "\u25CB Auto-Guard is OFF\nFollow the steps below (about 30 seconds)");
        status.setTextColor(on ? Color.parseColor("#34d399") : Color.parseColor("#fbbf24"));
        buildSteps();
        List<Store.Entry> items = Store.flagged(this);
        stats.setText("Checked " + Store.checked(this) + " messages \u00B7 Flagged " + items.size());
        list.removeAllViews();
        if (items.isEmpty()) { TextView e = text("Nothing flagged yet.", 14, MUTED, false); e.setPadding(dp(4), dp(8), 0, dp(4)); list.addView(e); return; }
        for (Store.Entry e : items) {
            LinearLayout row = new LinearLayout(this); row.setOrientation(LinearLayout.VERTICAL); row.setPadding(dp(14), dp(12), dp(14), dp(12)); row.setBackground(round(PANEL, 12));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2); lp.topMargin = dp(8); row.setLayoutParams(lp);
            boolean high = "HIGH".equals(e.severity);
            TextView t1 = text((high ? "HIGH RISK" : "MEDIUM RISK") + "  \u00B7  " + e.score + "/100", 12, high ? Color.parseColor("#fb7185") : Color.parseColor("#fbbf24"), true);
            String who = e.sender == null || e.sender.isEmpty() ? "Unknown sender" : e.sender;
            TextView t2 = text(who + (e.label.isEmpty() ? "" : " \u00B7 " + e.label), 14, TEXT, true);
            String snip = e.text.replace('\n', ' '); if (snip.length() > 110) snip = snip.substring(0, 107) + "...";
            TextView t3 = text(snip, 13, MUTED, false);
            TextView t4 = text(DateUtils.getRelativeTimeSpanString(e.time).toString() + "  \u00B7  tap to analyze", 11, MUTED, false);
            row.addView(t1); row.addView(t2); row.addView(t3); row.addView(t4);
            final String msg = e.text; row.setOnClickListener((View v) -> startActivity(new Intent(this, WebActivity.class).putExtra("text", msg)));
            list.addView(row);
        }
    }
}
