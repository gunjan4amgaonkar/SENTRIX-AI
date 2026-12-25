package com.sentinel.guard;

import android.content.Context;
import android.content.SharedPreferences;
import org.json.JSONArray;
import org.json.JSONObject;
import java.util.ArrayList;
import java.util.List;

/** Tiny on-phone log of flagged messages (SharedPreferences, never uploaded). Safe messages are counted but never stored. */
final class Store {
    static final class Entry {
        final String text, sender, pkg, severity, label; final int score; final long time;
        Entry(String text, String sender, String pkg, String severity, String label, int score, long time) {
            this.text = text; this.sender = sender; this.pkg = pkg; this.severity = severity; this.label = label; this.score = score; this.time = time;
        }
    }
    private static final int MAX = 50;
    private static SharedPreferences sp(Context c) { return c.getApplicationContext().getSharedPreferences("guard", Context.MODE_PRIVATE); }

    static synchronized void countChecked(Context c) { SharedPreferences p = sp(c); p.edit().putInt("checked", p.getInt("checked", 0) + 1).apply(); }
    static int checked(Context c) { return sp(c).getInt("checked", 0); }

    static synchronized void addFlagged(Context c, Entry e) {
        try {
            JSONArray old = new JSONArray(sp(c).getString("flagged", "[]")); JSONArray out = new JSONArray();
            out.put(new JSONObject().put("t", e.text).put("s", e.sender).put("p", e.pkg).put("v", e.severity).put("l", e.label).put("c", e.score).put("ts", e.time));
            for (int i = 0; i < old.length() && out.length() < MAX; i++) out.put(old.get(i));
            sp(c).edit().putString("flagged", out.toString()).apply();
        } catch (Exception ignored) { }
    }
    static synchronized List<Entry> flagged(Context c) {
        List<Entry> list = new ArrayList<>();
        try {
            JSONArray a = new JSONArray(sp(c).getString("flagged", "[]"));
            for (int i = 0; i < a.length(); i++) { JSONObject o = a.getJSONObject(i);
                list.add(new Entry(o.optString("t"), o.optString("s"), o.optString("p"), o.optString("v"), o.optString("l"), o.optInt("c"), o.optLong("ts"))); }
        } catch (Exception ignored) { }
        return list;
    }
    static synchronized void clear(Context c) { sp(c).edit().remove("flagged").remove("checked").apply(); }
}
