# Autonomous Pentest Agent (SQLi + XSS + File Upload)

Senior Research · Len Lopez · Advisor: Dr. Scarlato

An LLM-guided autonomous penetration-testing agent that detects **SQL injection**,
**cross-site scripting (XSS)**, and **insecure file-upload** weaknesses in web
applications. The agent is designed to be extended to additional vulnerability
classes by adding new `TestModule` implementations.

## File-upload testing

`FileUploadModule` exercises an authenticated upload form against three controls
and reports a finding only when one is bypassed (otherwise `[PASS]`):

* **Type** — allow-listed extensions (`.txt`/`.pdf`/`.jpg`) are accepted; blocked
  ones (`.php`, `.exe`) must be rejected. A double-extension probe (`evil.php.jpg`)
  is also observed.
* **Size** — a file over the server's cap must be rejected (HTTP 413).
* **Number** — several files in one field, and repeated uploads, are sent to see
  whether any per-request or per-account limit exists.

The upload form sits behind login, so the agent registers a throwaway account and
logs in first (`HttpEngine` keeps the session via a `CookieManager`). Configure it
in `Main.java`: set `config.testFileUpload = true` plus `registerUrl`, `loginUrl`,
`uploadUrl`, and `uploadFileField`.

## ⚠️ Authorized use only

This tool sends crafted test traffic to web applications. Run it **only** against
targets you are explicitly authorized to test — e.g. intentionally-vulnerable
training apps (OWASP WebGoat / Juice Shop), UCF-authorized vulnerable sites, or
systems your university has given you written permission to assess.

Authorization is **enforced in code**: `AuthorizationGate` blocks any request to a
host that is not on the configured allowlist. The allowlist is empty by default,
so the agent does nothing until you deliberately add an authorized target.

## Design in one paragraph

A `Crawler` finds testable inputs (form fields, URL params) on an authorized
target. For each input, the `Orchestrator` loop either tries each `TestModule`
systematically, or (optional) asks Claude via `ClaudeClient` which vulnerability
type and payload to try next and adapts from history. The gated `HttpEngine`
sends the payload and captures the response; the module's own detection logic
decides whether a vulnerability is present. `ResultLogger` records every finding
and run-level metrics (requests sent, time, findings by type, false positives),
which are what your poster's two research questions are measured from.

## Package layout (single `agent` package for simplicity)

| File | Role |
|------|------|
| `Main.java` | Entry point; configure target + run |
| `AgentConfig.java` | Allowlist, request budget, politeness delay, model name |
| `AuthorizationGate.java` | Hard scope enforcement (allowlist check) |
| `Crawler.java` | Fetch pages, extract `Endpoint`s |
| `TestModule.java` | Interface both vuln modules implement + `VulnType` enum |
| `SqlInjectionModule.java` | SQLi payloads + error/boolean/time detection |
| `XssModule.java` | XSS payloads + reflection/canary detection |
| `FileUploadModule.java` | Authenticated upload battery (type / size / number) |
| `HttpEngine.java` | Gated request sender + `HttpResult` |
| `ClaudeClient.java` | Anthropic API wrapper + `AgentDecision` (optional LLM mode) |
| `ResultLogger.java` | `Finding`, `RunMetrics`, report output |
| `Orchestrator.java` | The agent loop |

## Build & run

Java 17+. **No third-party dependencies** — form parsing uses `java.util.regex`
and all HTTP uses the built-in `java.net.http.HttpClient`, so you can build and
run with plain `javac` / `java` (no Gradle, no Jsoup):

```
javac -d out src/agent/*.java
java -cp out agent.Main
```

A `build.gradle` is also included if you prefer `gradle run`. Either way,
`agent.Main` does nothing until you authorize a target in `Main.java` (see the
authorization note above). To test the art-commission site, start it locally
(`python3 app.py`, serving `127.0.0.1:5000`) and run the agent — `Main.java` is
already configured for that target with the file-upload battery enabled.

### A note on `followLinks` (recon scope)

By default the crawler parses only the **start page**. Set
`config.followLinks = true` to follow same-host links and discover forms behind
the nav (login, register, booking). Leave it **off** against a *secure* target:
the current SQLi/XSS heuristics can false-positive on login/register forms
(input reflected into an HTML-escaped attribute, and flash-message length
changes), so enable link-following only against an intentionally-vulnerable
target or after tightening those detectors.

For `LLM_GUIDED` mode you also need the Anthropic Java SDK (commented out in
`build.gradle` until `ClaudeClient` is implemented) and your API key in the
environment — never hardcode it:

```
export ANTHROPIC_API_KEY=sk-ant-...      # macOS / Linux
```

## Roadmap

- **Flagship test target:** a self-built art-commissions website (also doubles as
  a Secure Coding course demo). Owned by us, so testing it is authorized.
- Wire up the real `ClaudeClient` call (tool use → structured decision).
- Extend the `Crawler` to follow in-scope links and pull GET query params.
- Add CSV/JSON export + detection-rate / false-positive metrics to `ResultLogger`.

## Status

This is a skeleton. The detection heuristics and payload lists are real and
runnable; the crawler, LLM call, and reporting have clearly-marked `TODO`s where
you fill in the specifics once your target is chosen.
