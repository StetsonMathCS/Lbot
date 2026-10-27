package agent;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A single testable input point discovered by the {@link Crawler}: one request
 * target (URL + method) plus the named parameters that can be injected.
 *
 * Example: a login form POSTing to /login with params {username, password} is
 * one Endpoint with two injectable parameters.
 */
public class Endpoint {

    public final String url;         // absolute URL to send to
    public final String method;       // "GET" or "POST"
    public final List<String> params; // injectable parameter names
    public final String contextHtml;  // the surrounding form HTML (for the LLM to read)

    /** Baseline/benign values for each param, used to build comparison requests. */
    public final Map<String, String> benignValues = new LinkedHashMap<>();

    public Endpoint(String url, String method, List<String> params, String contextHtml) {
        this.url = url;
        this.method = method;
        this.params = params;
        this.contextHtml = contextHtml;
    }

    @Override
    public String toString() {
        return method + " " + url + " params=" + params;
    }
}
