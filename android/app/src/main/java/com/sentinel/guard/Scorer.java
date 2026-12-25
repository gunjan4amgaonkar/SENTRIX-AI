package com.sentinel.guard;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/** Quick on-device screen: the same rule set + weights as the web engine's Level 1 rules (no network, no Android dependencies). */
public final class Scorer {
    public static final class Result {
        public final int score; public final String severity; public final String topLabel; public final List<String> labels;
        Result(int score, String severity, String topLabel, List<String> labels) { this.score = score; this.severity = severity; this.topLabel = topLabel; this.labels = labels; }
        public boolean risky() { return !"LOW".equals(severity); }
    }

    private static final int F = Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE;
    private static final Pattern[] NEUTRAL = new Pattern[Rules.NEUTRALIZERS.length];
    private static final Pattern[][] PATS = new Pattern[Rules.RULES.length][];
    private static final Pattern PASSIVE = Pattern.compile(Rules.PASSIVE_TXN, F);
    private static final Pattern SUSP_DOMAIN;
    private static final Pattern SHORT_LINK;
    private static final Pattern IP_LINK = Pattern.compile("(?:https?://)?\\b(?:\\d{1,3}\\.){3}\\d{1,3}(?::\\d+)?/", F);
    static {
        StringBuilder t = new StringBuilder(), sh = new StringBuilder();
        for (String x : Rules.SUSPICIOUS_TLDS) t.append(t.length() > 0 ? "|" : "").append(Pattern.quote(x));
        for (String x : Rules.SHORTENERS) sh.append(sh.length() > 0 ? "|" : "").append(Pattern.quote(x));
        SUSP_DOMAIN = Pattern.compile("\\b((?:[a-z0-9][a-z0-9-]*\\.)+)(?:" + t + ")\\b", F);
        SHORT_LINK = Pattern.compile("\\b(?:" + sh + ")/", F);
        for (int i = 0; i < NEUTRAL.length; i++) NEUTRAL[i] = Pattern.compile(Rules.NEUTRALIZERS[i], F);
        for (int i = 0; i < PATS.length; i++) {
            String[] src = (String[]) Rules.RULES[i][4]; PATS[i] = new Pattern[src.length];
            for (int k = 0; k < src.length; k++) PATS[i][k] = Pattern.compile(src[k], F);
        }
    }

    private static String refang(String t) {
        return t.replace("hxxp", "http").replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[@]", "@").replace("[:]", ":");
    }
    private static double compress(double x) {
        return x <= Rules.COMPRESS_ABOVE ? x : Rules.COMPRESS_ABOVE + (100 - Rules.COMPRESS_ABOVE) * (1 - Math.exp(-(x - Rules.COMPRESS_ABOVE) / (double) Rules.COMPRESS_SCALE));
    }

    public static Result score(String raw) {
        if (raw == null) raw = "";
        String text = refang(raw.length() > 6000 ? raw.substring(0, 6000) : raw);
        // anti-fraud wording such as "do not share your OTP" must not count as an OTP request
        char[] neutral = text.toCharArray(); boolean otpWarning = false;
        for (Pattern n : NEUTRAL) {
            java.util.regex.Matcher m = n.matcher(text);
            while (m.find()) { otpWarning = true; for (int i = m.start(); i < m.end(); i++) neutral[i] = ' '; }
        }
        String neutralText = new String(neutral);
        String bestLabelOverride = null; double sum = 0; int best = -1; int bestW = 0; List<String> labels = new ArrayList<>();
        for (int i = 0; i < PATS.length; i++) {
            String hay = (Boolean) Rules.RULES[i][3] ? neutralText : text; boolean hit = false;
            for (Pattern p : PATS[i]) if (p.matcher(hay).find()) { hit = true; break; }
            if (!hit) continue;
            int w = (Integer) Rules.RULES[i][2]; sum += w; labels.add((String) Rules.RULES[i][1]);
            if (w > bestW) { bestW = w; best = i; }
        }
        // link/entity signals the web engine also scores (kept small and capped so a bare link alone never raises an alert)
        int link = 0;
        java.util.regex.Matcher dm = SUSP_DOMAIN.matcher(text);
        while (dm.find()) { link += dm.group(1).contains("-") ? 20 : 10; if (link >= 22) break; }
        link = Math.min(link, 22);
        if (IP_LINK.matcher(text).find()) link += 14;
        if (SHORT_LINK.matcher(text).find()) link += 10;
        if (link > 0) { sum += link; labels.add("Suspicious link"); if (best < 0) bestLabelOverride = "Suspicious link"; }
        if (otpWarning) sum += Rules.OTP_WARNING_POINTS;
        if (PASSIVE.matcher(text).find()) sum += Rules.PASSIVE_TXN_POINTS;
        int total = (int) Math.round(Math.min(100, compress(Math.max(0, sum))));
        String sev = total >= Rules.HIGH ? "HIGH" : total >= Rules.MEDIUM ? "MEDIUM" : "LOW";
        return new Result(total, sev, best >= 0 ? (String) Rules.RULES[best][1] : bestLabelOverride != null ? bestLabelOverride : "", labels);
    }
}
