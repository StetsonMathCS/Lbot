package agent;

/**
 * Entry point. Configure the AUTHORIZED target, then run.
 *
 * The allowlist is empty by default and the agent will refuse to send anything
 * until you authorize a host below. Only add hosts you have explicit written
 * permission to test (OWASP training apps, UCF-authorized sites, or a
 * university-approved target).
 */
public class Main {
    public static void main(String[] args) {
        AgentConfig config = new AgentConfig();

        // --- Authorize your target here (example: a local OWASP training app) ---
        // config.authorize("localhost");
        // String start = "http://localhost:3000/";   // e.g. local Juice Shop

        config.mode = AgentConfig.Mode.SYSTEMATIC;  // switch to LLM_GUIDED once ClaudeClient is wired

        if (config.allowedHosts.isEmpty()) {
            System.out.println("No authorized target configured. Edit Main.java: "
                + "call config.authorize(\"<host>\") and set the start URL, "
                + "using only a target you are permitted to test.");
            return;
        }

        // new Orchestrator(config).run(start);
    }
}
