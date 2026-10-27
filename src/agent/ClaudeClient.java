package agent;

import java.util.List;

/**
 * Optional LLM decision core (used only in AgentConfig.Mode.LLM_GUIDED).
 *
 * Instead of brute-forcing every payload, Claude is given the endpoint's HTML
 * and the history of what has been tried, and it chooses the next move — which
 * vulnerability class, which parameter, which payload — and explains why. That
 * stated reasoning is the evidence for the "replicates a human tester" angle.
 *
 * Wiring note: uses the Anthropic Java SDK (com.anthropic:anthropic-java).
 * Reads ANTHROPIC_API_KEY from the environment — never hardcode the key.
 *
 *   AnthropicClient client = AnthropicOkHttpClient.fromEnv();
 *
 * The call should use TOOL USE (function calling): define one tool whose input
 * schema is {vulnType, targetParam, payload, reasoning, continueTesting} and
 * parse the tool_use block straight into an AgentDecision. That is far more
 * reliable than parsing free-text JSON.
 */
public class ClaudeClient {

    private final AgentConfig config;

    public ClaudeClient(AgentConfig config) {
        this.config = config;
    }

    /**
     * Ask Claude for the next action against this endpoint given the history so far.
     *
     * TODO: implement the actual SDK call. Pseudocode:
     *   1. Build a system prompt:
     *      - role: authorized security tester for an academic research project
     *      - scope: ONLY the authorized target; detection, not data theft
     *      - the two vuln types (SQLI, XSS) with a one-line description each
     *      - endpoint.contextHtml (the form)
     *      - a compact summary of `history` (payloads tried + whether each hit)
     *   2. Define a "choose_next_action" tool with the AgentDecision schema.
     *   3. client.messages().create(... tools(choose_next_action) ...)
     *   4. Read the tool_use input into an AgentDecision and return it.
     */
    public AgentDecision decideNextMove(Endpoint endpoint, List<HttpResult> history) {
        // Placeholder so the project compiles and runs in SYSTEMATIC mode.
        AgentDecision stub = new AgentDecision();
        stub.continueTesting = false;
        stub.reasoning = "ClaudeClient not yet implemented; use SYSTEMATIC mode.";
        return stub;
    }
}
