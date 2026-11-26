# CLAUDE.md — project context for Claude Code

## What this is

An **autonomous, LLM-guided penetration-testing agent** (Java) that detects
**SQL injection** and **cross-site scripting (XSS)** vulnerabilities in web
applications. It is the build for a Senior Research project (advisor: Dr.
Scarlato) on whether an LLM-guided agent can match a human tester's reasoning.

The two poster research questions the metrics must answer:
1. What is the effect of the agent on a **known-vulnerable** website?
2. What is the effect of the agent on **community** websites?

## ⚠️ Authorized use only — non-negotiable

This tool sends attack traffic. It must only ever run against targets we own or
are explicitly authorized to test. Authorization is **enforced in code** by
`AuthorizationGate`, which blocks any request to a host not on the allowlist in
`AgentConfig`. The allowlist is empty by default. Never weaken, bypass, or
default-populate this gate. Never add a real third-party host to the allowlist.

## Architecture (one shared engine, pluggable vuln modules)

The loop is vuln-agnostic; only payload generation + detection differ per class.

- `Main` — entry point; configure the authorized target here.
- `AgentConfig` — allowlist, request budget, delay, mode, model id.
- `AuthorizationGate` — hard scope enforcement (the safety core).
- `Crawler` — fetches an authorized page, extracts `Endpoint`s (forms/params).
- `TestModule` (interface) + `VulnType` — the contract every vuln module implements.
- `SqlInjectionModule` — error / boolean / time-based SQLi detection.
- `XssModule` — reflected-XSS detection via a unique canary token.
- `HttpEngine` — gated request sender (every send passes through the gate).
- `ClaudeClient` + `AgentDecision` — optional LLM decision core (LLM_GUIDED mode).
- `ResultLogger` — findings + run metrics (the data behind the two questions).
- `Orchestrator` — the recon → decide → execute → log loop.

**To add a vulnerability class:** add a value to `VulnType`, write a class that
implements `TestModule`, and register it in `Orchestrator`. Change nothing else.

## Design rules

- Detection, not exploitation. The goal is confirming a vuln exists, not stealing
  data. Keep payloads at the detection level.
- Keep the two modes working: `SYSTEMATIC` (no API key) and `LLM_GUIDED` (needs one).
- Never hardcode the Anthropic API key — read `ANTHROPIC_API_KEY` from the env.
- Respect `requestDelayMs` and `maxTotalRequests`; this tool must stay low-impact.

## Build / run

Java 17+. Uses Jsoup (HTML parsing). Gradle build via `build.gradle`
(`sourceSets` points at the flat `src/agent` layout — don't restructure).

```
gradle run        # runs agent.Main (does nothing until a target is authorized)
```

## Roadmap / where this is going

- **Flagship test target:** an art-commissions website (also serves as the CSEC
  302 Secure Coding demo). Built separately; the agent will test it with
  authorization, since we own it. More owned/authorized targets (OWASP training
  apps, UCF-authorized vulnerable sites) come after.
- Wire up the real `ClaudeClient` call using tool use (structured decision).
- Extend `Crawler` to follow in-scope links and pull GET query params.
- Add CSV/JSON export + detection-rate / false-positive computation to
  `ResultLogger` for the poster.
