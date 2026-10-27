package agent;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.StringJoiner;

/**
 * Sends requests and captures responses. EVERY send is gated by
 * {@link AuthorizationGate} first, so nothing leaves for an unauthorized host.
 * Also enforces the politeness delay and the global request cap from config.
 */
public class HttpEngine {

    private final AgentConfig config;
    private final AuthorizationGate gate;
    private final HttpClient client;
    private int requestCount = 0;

    public HttpEngine(AgentConfig config, AuthorizationGate gate) {
        this.config = config;
        this.gate = gate;
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    public int requestsSent() { return requestCount; }

    /** Simple GET (used by the crawler). */
    public HttpResult get(String url) {
        return send(url, "GET", null, null);
    }

    /**
     * Send one test request, injecting {@code payload} into {@code paramName}
     * while filling other params with their benign values.
     */
    public HttpResult sendPayload(Endpoint ep, String paramName, String payload) {
        Map<String, String> values = new java.util.LinkedHashMap<>(ep.benignValues);
        values.put(paramName, payload);
        return send(ep.url, ep.method, values, payload);
    }

    private HttpResult send(String url, String method, Map<String, String> params, String payload) {
        HttpResult r = new HttpResult();
        r.payloadUsed = payload;

        // --- scope + budget enforcement ---
        gate.assertAllowed(url);
        if (requestCount >= config.maxTotalRequests) {
            r.error = "request budget exhausted (" + config.maxTotalRequests + ")";
            return r;
        }
        politeDelay();
        requestCount++;

        try {
            String query = encode(params);
            HttpRequest.Builder b = HttpRequest.newBuilder().timeout(Duration.ofSeconds(15));

            if ("POST".equals(method)) {
                b.uri(URI.create(url))
                 .header("Content-Type", "application/x-www-form-urlencoded")
                 .POST(HttpRequest.BodyPublishers.ofString(query == null ? "" : query));
            } else {
                String full = (query == null || query.isEmpty()) ? url : url + "?" + query;
                gate.assertAllowed(full); // re-check with query string attached
                b.uri(URI.create(full)).GET();
            }

            long start = System.currentTimeMillis();
            HttpResponse<String> resp = client.send(b.build(), HttpResponse.BodyHandlers.ofString());
            r.responseTimeMs = System.currentTimeMillis() - start;
            r.statusCode = resp.statusCode();
            r.body = resp.body();
        } catch (Exception e) {
            r.error = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        return r;
    }

    private String encode(Map<String, String> params) {
        if (params == null || params.isEmpty()) return null;
        StringJoiner sj = new StringJoiner("&");
        for (Map.Entry<String, String> e : params.entrySet()) {
            sj.add(URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8)
                    + "=" + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8));
        }
        return sj.toString();
    }

    private void politeDelay() {
        try { Thread.sleep(config.requestDelayMs); }
        catch (InterruptedException e) { Thread.currentThread().interrupt(); }
    }
}
