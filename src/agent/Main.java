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

        // --- Authorized target: the student's own art-commission site ----------
        // Run locally first:  python3 app.py   (serves on 127.0.0.1:5000)
        config.authorize("127.0.0.1");
        String base = "http://127.0.0.1:5000";
        String start = base + "/";

        config.mode = AgentConfig.Mode.SYSTEMATIC;  // switch to LLM_GUIDED once ClaudeClient is wired

        // Turn on the authenticated file-upload battery (type / size / number).
        config.testFileUpload   = true;
        config.registerUrl      = base + "/register";
        config.loginUrl         = base + "/login";
        config.uploadUrl        = base + "/commission/new";
        config.uploadFileField  = "attachment";
        config.uploadSizeCapBytes = 1024 * 1024;     // matches the site's 1 MB cap

        if (config.allowedHosts.isEmpty()) {
            System.out.println("No authorized target configured. Edit Main.java: "
                + "call config.authorize(\"<host>\") and set the start URL, "
                + "using only a target you are permitted to test.");
            return;
        }

        new Orchestrator(config).run(start);
    }
}
