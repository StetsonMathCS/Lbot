package agent;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/**
 * Collects findings and run-level metrics. These metrics are exactly what your
 * poster's two research questions are measured from:
 *
 *   Q1 "effect on the vulnerable website"  -> findings-by-type, confirmed vs
 *       suspected, requests sent, time taken against a KNOWN-vulnerable target.
 *   Q2 "effect on community websites"       -> the same metrics, but the "effect"
 *       framing is about footprint/impact on a real site (requests sent, time,
 *       what was found) — run per target so results can be compared.
 */
public class ResultLogger {

    /** One vulnerability finding. */
    public static class Finding {
        public final String target;
        public final VulnType type;
        public final String param;
        public final String payload;
        public final double confidence;
        public final String evidence;

        public Finding(String target, VulnType type, String param,
                       String payload, double confidence, String evidence) {
            this.target = target;
            this.type = type;
            this.param = param;
            this.payload = payload;
            this.confidence = confidence;
            this.evidence = evidence;
        }
    }

    private final List<Finding> findings = new ArrayList<>();
    private final Map<VulnType, Integer> countByType = new EnumMap<>(VulnType.class);
    private long startMs = System.currentTimeMillis();

    public void record(String target, VulnType type, String param,
                       String payload, double confidence, String evidence) {
        findings.add(new Finding(target, type, param, payload, confidence, evidence));
        countByType.merge(type, 1, Integer::sum);
        System.out.printf("  [FOUND] %-4s  param=%-12s  conf=%.2f  %s%n",
                type, param, confidence, evidence);
    }

    /** Print the run summary — the numbers you carry to the poster. */
    public void summarize(int requestsSent) {
        long elapsed = System.currentTimeMillis() - startMs;
        System.out.println("\n==================== RUN SUMMARY ====================");
        System.out.println("Total findings : " + findings.size());
        for (VulnType t : VulnType.values()) {
            System.out.printf("  %-5s : %d%n", t, countByType.getOrDefault(t, 0));
        }
        System.out.println("Requests sent  : " + requestsSent);
        System.out.printf ("Time elapsed   : %.1f s%n", elapsed / 1000.0);
        System.out.println("====================================================");
        // TODO: also write findings to CSV/JSON so you can chart them on the poster.
        // TODO: when testing a target whose true vulns are known (OWASP labs),
        //       compute detection rate and false-positive rate against ground truth.
    }

    public List<Finding> findings() { return findings; }
}
