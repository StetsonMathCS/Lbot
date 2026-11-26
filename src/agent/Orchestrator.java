package agent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The agent loop. For each discovered endpoint and each injectable parameter, it
 * runs the two test modules. In SYSTEMATIC mode it tries each module's payloads
 * in order; in LLM_GUIDED mode it asks Claude what to try next and adapts.
 *
 * The loop is vuln-agnostic: it knows only about the TestModule interface, so
 * adding a third vuln class requires no change here beyond registering a module.
 */
public class Orchestrator {

    private final AgentConfig config;
    private final HttpEngine engine;
    private final Crawler crawler;
    private final ClaudeClient llm;
    private final ResultLogger logger = new ResultLogger();
    private final List<TestModule> modules = new ArrayList<>();

    public Orchestrator(AgentConfig config) {
        this.config = config;
        AuthorizationGate gate = new AuthorizationGate(config);
        this.engine = new HttpEngine(config, gate);
        this.crawler = new Crawler(engine, config.followLinks);
        this.llm = new ClaudeClient(config);

        // Register the two required modules. Add more here later.
        modules.add(new SqlInjectionModule());
        modules.add(new XssModule());
    }

    /** Run the agent against one authorized start page. */
    public void run(String startUrl) {
        System.out.println("Scanning (authorized): " + startUrl + "  [mode=" + config.mode + "]");

        List<Endpoint> endpoints = crawler.discover(startUrl);
        System.out.println("Discovered " + endpoints.size() + " endpoint(s) with inputs.\n");

        for (Endpoint ep : endpoints) {
            System.out.println("Testing " + ep);
            for (String param : ep.params) {
                if (config.mode == AgentConfig.Mode.LLM_GUIDED) {
                    testParamLlmGuided(ep, param);
                } else {
                    testParamSystematic(ep, param);
                }
            }
        }

        // Authenticated file-upload battery (type / size / number). Runs only
        // when configured; the upload form sits behind login, so the agent
        // registers a throwaway account and logs in first.
        if (config.testFileUpload && config.uploadUrl != null) {
            runFileUploadPhase();
        }

        logger.summarize(engine.requestsSent());
    }

    /** Register + log in a throwaway account, then run the upload tester. */
    private void runFileUploadPhase() {
        System.out.println("\nAuthenticating for file-upload test as \""
                + config.testUsername + "\"...");

        // Register (ignore failure — the account may already exist from a prior run).
        if (config.registerUrl != null) {
            Map<String, String> reg = new LinkedHashMap<>();
            reg.put("username", config.testUsername);
            reg.put("email", config.testEmail);
            reg.put("password", config.testPassword);
            engine.postForm(config.registerUrl, reg);
        }

        // Log in (session cookie is retained by the engine's CookieManager).
        Map<String, String> creds = new LinkedHashMap<>();
        creds.put("username", config.testUsername);
        creds.put("password", config.testPassword);
        HttpResult login = engine.postForm(config.loginUrl, creds);
        boolean authed = !login.failed() && login.body != null
                && !login.body.contains("Incorrect username or password");
        if (!authed) {
            System.out.println("  Login failed; skipping file-upload test.");
            return;
        }
        System.out.println("  Logged in.");

        Map<String, String> baseFields = new LinkedHashMap<>();
        baseFields.put("title", "Pentest reference upload");
        baseFields.put("commission_type", "Other");
        baseFields.put("budget", "");
        baseFields.put("description", "Automated file-upload test submission.");

        new FileUploadModule(engine, logger, config.uploadUrl, config.uploadFileField,
                baseFields, config.uploadSizeCapBytes).run();
    }

    /** SYSTEMATIC: try every module's payloads against this parameter. */
    private void testParamSystematic(Endpoint ep, String param) {
        HttpResult baseline = engine.sendPayload(ep, param, ep.benignValues.getOrDefault(param, "test"));

        for (TestModule module : modules) {
            for (String payload : module.generatePayloads(ep, param)) {
                HttpResult result = engine.sendPayload(ep, param, payload);
                TestModule.Detection d = module.detect(payload, result, baseline);
                if (d.vulnerable) {
                    logger.record(ep.url, module.type(), param, payload, d.confidence, d.evidence);
                    break; // found this vuln type here; move on
                }
            }
        }
    }

    /** LLM_GUIDED: let Claude pick the next vuln/param/payload and adapt from history. */
    private void testParamLlmGuided(Endpoint ep, String param) {
        List<HttpResult> history = new ArrayList<>();
        for (int attempt = 0; attempt < config.maxAttemptsPerEndpoint; attempt++) {
            AgentDecision decision = llm.decideNextMove(ep, history);
            if (decision == null || !decision.continueTesting) break;

            TestModule module = moduleFor(decision.vulnType);
            if (module == null) break;

            // Use the LLM's payload if given, else let the module generate one.
            List<String> payloads = (decision.payload != null)
                    ? List.of(decision.payload)
                    : module.generatePayloads(ep, decision.targetParam);

            for (String payload : payloads) {
                HttpResult result = engine.sendPayload(ep, decision.targetParam, payload);
                history.add(result);
                TestModule.Detection d = module.detect(payload, result, null);
                if (d.vulnerable) {
                    logger.record(ep.url, module.type(), decision.targetParam,
                            payload, d.confidence,
                            d.evidence + " | LLM reasoning: " + decision.reasoning);
                    return;
                }
            }
        }
    }

    private TestModule moduleFor(VulnType type) {
        for (TestModule m : modules) if (m.type() == type) return m;
        return null;
    }
}
