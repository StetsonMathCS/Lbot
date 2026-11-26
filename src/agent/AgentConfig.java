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

    /**
     * Follow same-host links during recon so forms behind the nav (login,
     * register, booking) are found, not just forms on the start page. OFF by
     * default: on a secure target the current SQLi/XSS heuristics false-positive
     * on login/register, so enable this only against a vulnerable target or
     * after tightening the detectors.
     */
    public boolean followLinks = false;

    /** Claude model id for LLM mode. Set to the current model before running. */
    public String model = "claude-sonnet-4-5"; // TODO: confirm current model id

    // --- File-upload testing -------------------------------------------------
    /** Turn on the authenticated file-upload test battery (type / size / number). */
    public boolean testFileUpload = false;
    /** Registration, login, and upload endpoints on the authorized target. */
    public String registerUrl;
    public String loginUrl;
    public String uploadUrl;
    /** Name of the file <input> on the upload form (auto-detected if possible). */
    public String uploadFileField = "attachment";
    /** The server's advertised size cap, used to size the oversized-file probe. */
    public long uploadSizeCapBytes = 1024 * 1024;
    /** Throwaway account the agent registers/logs in with to reach the form. */
    public String testUsername = "pentester";
    public String testEmail = "pentester@example.com";
    public String testPassword = "Pentest12345";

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
