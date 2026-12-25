package com.sentinel.guard;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;

/** Check one incoming message on the phone; if it looks like a scam, store it and show a warning notification. */
final class Guard {
    static final String CHANNEL = "scam_warnings";
    private static int seq = 0;

    static void ensureChannel(Context c) {
        NotificationManager nm = (NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE);
        if (nm.getNotificationChannel(CHANNEL) == null) {
            NotificationChannel ch = new NotificationChannel(CHANNEL, "Scam warnings", NotificationManager.IMPORTANCE_HIGH);
            ch.setDescription("Warns you when a new SMS or WhatsApp message looks like a scam");
            nm.createNotificationChannel(ch);
        }
    }

    /** @return true if a warning was raised */
    static boolean handle(Context c, String pkg, String sender, String text) {
        if (text == null || text.trim().length() < 12) return false;
        Store.countChecked(c);
        Scorer.Result r = Scorer.score(text);
        if (!r.risky()) return false; // safe messages are not stored and never interrupt the user
        Store.addFlagged(c, new Store.Entry(text, sender, pkg, r.severity, r.topLabel, r.score, System.currentTimeMillis()));
        warn(c, sender, text, r);
        return true;
    }

    private static void warn(Context c, String sender, String text, Scorer.Result r) {
        ensureChannel(c);
        int id = (int) (System.currentTimeMillis() % 100000) * 10 + (seq++ % 10);
        Intent open = new Intent(c, WebActivity.class).putExtra("text", text).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP);
        PendingIntent pi = PendingIntent.getActivity(c, id, open, PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
        String who = (sender == null || sender.trim().isEmpty()) ? "a message" : sender.trim();
        String title = ("HIGH".equals(r.severity) ? "Likely scam" : "Possible scam") + " message from " + who;
        String body = (r.topLabel.isEmpty() ? "This message looks risky." : r.topLabel + ".") + " Don't pay, click or call back. Tap to verify with Sentinel.";
        Notification.Builder b = new Notification.Builder(c, CHANNEL)
            .setSmallIcon(R.drawable.ic_stat).setContentTitle(title).setContentText(body)
            .setStyle(new Notification.BigTextStyle().bigText(body)).setContentIntent(pi).setAutoCancel(true)
            .setCategory(Notification.CATEGORY_MESSAGE).setColor(0xFF5B6CFF);
        ((NotificationManager) c.getSystemService(Context.NOTIFICATION_SERVICE)).notify(id, b.build());
    }
}
