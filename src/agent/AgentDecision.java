package agent;

/**
 * A structured decision returned by the LLM in LLM_GUIDED mode: which vuln type
 * to try, against which parameter, and (optionally) a specific payload, plus the
 * model's stated reasoning — which you log as evidence of human-like reasoning
 * for your research write-up.
 */
public class AgentDecision {
    public VulnType vulnType;
    public String targetParam;
    public String payload;        // optional; null => let the module generate
    public String reasoning;      // the model's explanation, for your logs
    public boolean continueTesting = true;
}
