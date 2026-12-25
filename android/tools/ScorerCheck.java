import com.sentinel.guard.Scorer;
import java.nio.file.*; import java.util.*;
/** Compares the phone's quick scorer with the web engine's golden results: every MEDIUM/HIGH message must be flagged, LOW ones must not be. */
public class ScorerCheck {
    public static void main(String[] a) throws Exception {
        int miss = 0, falseAlarm = 0, n = 0, sevMatch = 0;
        for (String line : Files.readAllLines(Paths.get(a[0]))) {
            String[] p = line.split("\t", 4); String text = p[3].replace("\\n", "\n");
            Scorer.Result r = Scorer.score(text); n++;
            boolean expectRisky = !p[1].equals("LOW"); boolean ok = r.risky() == expectRisky; if (r.severity.equals(p[1])) sevMatch++;
            if (!ok) { if (expectRisky) miss++; else falseAlarm++; }
            System.out.printf("%-4s %-34s web=%-6s %3s  phone=%-6s %3d  %s%n", ok ? "ok" : "BAD", p[0], p[1], p[2], r.severity, r.score, r.topLabel);
        }
        System.out.printf("%n%d messages, missed scams: %d, false alarms: %d, exact severity matches: %d%n", n, miss, falseAlarm, sevMatch);
        if (miss + falseAlarm > 0) System.exit(1);
    }
}
