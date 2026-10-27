package agent;

import java.net.URI;

/**
 * Scope enforcement. This is the single checkpoint that keeps the agent from
 * ever touching an unauthorized host. Every outbound request in {@link HttpEngine}
 * must pass through {@link #assertAllowed(String)} first.
 *
 * Designing scope as a hard gate (rather than a convention) is standard practice
 * for responsible pentest tooling, and it directly supports the research design:
 * the allowlist is where "the vulnerable website" and "community websites" are
 * each explicitly defined and separated for measurement.
 */
public class AuthorizationGate {

    private final AgentConfig config;

    public AuthorizationGate(AgentConfig config) {
        this.config = config;
    }

    /** True if the URL's host is on the configured allowlist. */
    public boolean isAllowed(String url) {
        try {
            String host = URI.create(url).getHost();
            if (host == null) return false;
            host = host.toLowerCase();
            for (String allowed : config.allowedHosts) {
                if (host.equals(allowed)) return true;
            }
            return false;
        } catch (IllegalArgumentException e) {
            return false; // malformed URL -> not allowed
        }
    }

    /** Throws if the URL is not authorized. Call before EVERY request. */
    public void assertAllowed(String url) {
        if (!isAllowed(url)) {
            throw new SecurityException(
                "BLOCKED: '" + url + "' is not on the authorized allowlist. "
                + "Add its host via AgentConfig.authorize(...) only if you have "
                + "explicit written permission to test it.");
        }
    }
}
