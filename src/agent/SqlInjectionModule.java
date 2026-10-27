package agent;

import java.util.List;

/**
 * SQL injection detection module.
 *
 * Uses three classic, well-documented detection techniques (the same ones every
 * secure-coding course teaches). The emphasis is on DETECTION — confirming a
 * vulnerability exists — not on data exfiltration. That matches the research
 * goal (does the agent find the bug?) and keeps the tool appropriate for
 * authorized assessment.
 *
 *   1. Error-based   : a broken SQL string makes the app leak a DB error.
 *   2. Boolean-based : a TRUE condition and a FALSE condition produce
 *                      meaningfully different responses.
 *   3. Time-based    : a payload that tells the DB to sleep makes the
 *                      response measurably slower.
 */
public class SqlInjectionModule implements TestModule {

    /** Substrings that indicate a database error surfaced in the response. */
    private static final String[] DB_ERROR_SIGNATURES = {
        "sql syntax", "mysql_fetch", "ora-", "odbc", "sqlite error",
        "postgresql", "syntax error", "unclosed quotation mark",
        "quoted string not properly terminated", "pg_query", "sqlstate",
        "you have an error in your sql syntax", "warning: mysql"
    };

    /** How long a time-based payload asks the DB to wait, in seconds. */
    private static final int SLEEP_SECONDS = 4;

    @Override
    public VulnType type() { return VulnType.SQLI; }

    @Override
    public List<String> generatePayloads(Endpoint endpoint, String paramName) {
        // Standard detection probes. Order matters a little: cheap error probes
        // first, the slow time-based probe last.
        return List.of(
            "'",                                   // error probe
            "\"",                                  // error probe (double quote)
            "' OR '1'='1",                          // boolean TRUE
            "' OR '1'='2",                          // boolean FALSE (contrast)
            "' AND SLEEP(" + SLEEP_SECONDS + ")-- " // time-based (MySQL)
            // TODO: add DB-specific time probes once the target DBMS is known,
            // e.g. PostgreSQL: "'; SELECT pg_sleep(4)--"
        );
    }

    @Override
    public Detection detect(String payload, HttpResult result, HttpResult baseline) {
        if (result.failed()) return Detection.negative();

        // 1. Error-based: did a DB error string appear?
        if (result.body != null) {
            String body = result.body.toLowerCase();
            for (String sig : DB_ERROR_SIGNATURES) {
                if (body.contains(sig)) {
                    return new Detection(true, 0.9,
                        "DB error signature in response: \"" + sig + "\"");
                }
            }
        }

        // 3. Time-based: did a SLEEP payload delay the response?
        if (payload.toLowerCase().contains("sleep")
                && result.responseTimeMs >= SLEEP_SECONDS * 1000L) {
            return new Detection(true, 0.85,
                "response delayed " + result.responseTimeMs + "ms after time-based payload");
        }

        // 2. Boolean-based: compare TRUE-condition response to the benign baseline.
        // A real check compares a TRUE payload vs a FALSE payload length/content.
        // Here we flag a large divergence from baseline as a weaker signal.
        if (baseline != null && baseline.body != null && result.body != null
                && payload.contains("'1'='1")) {
            int diff = Math.abs(result.body.length() - baseline.body.length());
            if (diff > 50) { // tune threshold per target
                return new Detection(true, 0.6,
                    "boolean-TRUE response differs from baseline by " + diff + " chars");
            }
        }

        return Detection.negative();
    }
}
