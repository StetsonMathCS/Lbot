package agent;

/** The vulnerability classes this agent tests for. Required: SQLI and XSS. */
public enum VulnType {
    SQLI,
    XSS
    // Add more here (e.g. CSRF, SSTI) and write a matching TestModule later.
}
