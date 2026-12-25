package com.sentinel.guard;

import android.app.Notification;
import android.os.Bundle;
import android.service.notification.NotificationListenerService;
import android.service.notification.StatusBarNotification;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.Set;

/** Reads the text of incoming SMS / WhatsApp notifications (only after the user grants Notification access) and runs them through Guard. */
public class GuardService extends NotificationListenerService {
    private static final Set<String> WATCHED = new HashSet<>(Arrays.asList(
        "com.whatsapp", "com.whatsapp.w4b", "com.google.android.apps.messaging", "com.android.mms", "com.samsung.android.messaging",
        "com.oneplus.mms", "com.miui.mms", "com.truecaller", "org.telegram.messenger"));
    private static final Set<Integer> SEEN = new LinkedHashSet<>();

    @Override public void onNotificationPosted(StatusBarNotification sbn) {
        try {
            if (sbn == null || getPackageName().equals(sbn.getPackageName())) return;
            Notification n = sbn.getNotification(); if (n == null) return;
            if ((n.flags & (Notification.FLAG_GROUP_SUMMARY | Notification.FLAG_ONGOING_EVENT)) != 0) return;
            String pkg = sbn.getPackageName();
            if (!WATCHED.contains(pkg) && !Notification.CATEGORY_MESSAGE.equals(n.category)) return;
            Bundle x = n.extras; if (x == null) return;
            CharSequence big = x.getCharSequence(Notification.EXTRA_BIG_TEXT), small = x.getCharSequence(Notification.EXTRA_TEXT), title = x.getCharSequence(Notification.EXTRA_TITLE);
            String text = String.valueOf(big != null ? big : small != null ? small : "");
            if (text.isEmpty() || text.matches("(?i)^\\d+ (new )?messages?.*")) return;
            int key = (pkg + "|" + text).hashCode();
            synchronized (SEEN) { if (!SEEN.add(key)) return; if (SEEN.size() > 80) SEEN.remove(SEEN.iterator().next()); }
            Guard.handle(this, pkg, title == null ? "" : title.toString(), text);
        } catch (Exception ignored) { /* never crash the listener */ }
    }
}
