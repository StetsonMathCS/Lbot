package agent;

import java.util.ArrayList;
import java.util.List;

/**
 * Agent configuration. The allowlist is the safety core of the whole tool:
 * the {@link AuthorizationGate} refuses to let the {@link HttpEngine} send a
 * request to any host not listed here. It is empty by default on purpose.
 */
public class AgentConfig {

    /** Hosts the agent is AUTHORIZED to test. Empty = agent does nothing. */
    public final List<String> allowedHosts = new ArrayList<>();

    /** Max test requests per endpoint before giving up (keeps footprint bounded). */
    public int maxAttemptsPerEndpoint = 8;

    /** Delay between requests in ms. Politeness / avoids hammering the target. */
    public long requestDelayMs = 300;

    /** Overall cap on total requests in a run (safety brake). */
    public int maxTotalRequests = 2000;

    /** Which decision mode the orchestrator uses. */
    public Mode mode = Mode.SYSTEMATIC;

    /** Claude model id for LLM mode. Set to the current model before running. */
    public String model = "claude-sonnet-4-5"; // TODO: confirm current model id

    public enum Mode {
        /** Try each module's payloads in order. No API key needed. */
        SYSTEMATIC,
        /** Ask Claude which vuln/payload to try next and adapt. Needs API key. */
        LLM_GUIDED
    }

    /** Convenience: authorize a host (e.g. "localhost", "owasp-juice.local"). */
    public AgentConfig authorize(String host) {
        allowedHosts.add(host.toLowerCase());
        return this;
    }
}
