package agent;

import java.util.List;
import java.util.Map;

/**
 * The common contract every vulnerability-test module implements. SQLi and XSS
 * are the two required modules; adding another vuln class later means writing a
 * new class that implements this interface and registering it in the Orchestrator.
 *
 * The split is deliberate: the Orchestrator, HttpEngine, logging, and LLM
 * decision core are all vuln-agnostic. Only payload generation and detection
 * differ per class, and those live here.
 */
public interface TestModule {

    /** Which vulnerability class this module tests for. */
    VulnType type();

    /**
     * Candidate payloads to try against one input point. For a real run the
     * module may return several; the engine sends each and calls {@link #detect}.
     *
     * @param endpoint the input point under test
     * @param paramName the specific parameter being injected
     */
    List<String> generatePayloads(Endpoint endpoint, String paramName);

    /**
     * Decide whether a response indicates this vulnerability is present.
     *
     * @param payload   the payload that was sent
     * @param result    the response to the payload request
     * @param baseline   a response to a benign/original request, for comparison
     *                  (may be null if not captured)
     * @return a Detection verdict (vulnerable? how confident? why?)
     */
    Detection detect(String payload, HttpResult result, HttpResult baseline);

    /** Verdict returned by {@link #detect}. */
    class Detection {
        public final boolean vulnerable;
        public final double confidence;   // 0.0 - 1.0
        public final String evidence;      // human-readable reason, for the report

        public Detection(boolean vulnerable, double confidence, String evidence) {
            this.vulnerable = vulnerable;
            this.confidence = confidence;
            this.evidence = evidence;
        }

        public static Detection negative() {
            return new Detection(false, 0.0, "no indicator observed");
        }
    }
}
