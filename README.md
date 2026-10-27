# Autonomous Pentest Agent (SQLi + XSS)

Senior Research · Len Lopez · Advisor: Dr. Scarlato

An LLM-guided autonomous penetration-testing agent that detects **SQL injection**
and **cross-site scripting (XSS)** vulnerabilities in web applications. The agent
is designed to be extended to additional vulnerability classes by adding new
`TestModule` implementations.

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
| `HttpEngine.java` | Gated request sender + `HttpResult` |
| `ClaudeClient.java` | Anthropic API wrapper + `AgentDecision` (optional LLM mode) |
| `ResultLogger.java` | `Finding`, `RunMetrics`, report output |
| `Orchestrator.java` | The agent loop |

## Build

Suggested dependencies (Gradle):

```
dependencies {
    implementation 'org.jsoup:jsoup:1.17.2'              // HTML parsing
    implementation 'com.anthropic:anthropic-java:1.0.0'  // check latest version
}
```

Java 17+ (uses the built-in `java.net.http.HttpClient`).

Set your API key as an environment variable before running in LLM mode:

```
set ANTHROPIC_API_KEY=sk-ant-...     (Windows)
```

## Status

This is a skeleton. The detection heuristics and payload lists are real and
runnable; the crawler, LLM call, and reporting have clearly-marked `TODO`s where
you fill in the specifics once your target is chosen.
