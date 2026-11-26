package agent;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.StringJoiner;

/**
 * Sends requests and captures responses. EVERY send is gated by
 * {@link AuthorizationGate} first, so nothing leaves for an unauthorized host.
 * Also enforces the politeness delay and the global request cap from config.
 *
 * A {@link CookieManager} is attached so a login session persists across
 * requests — this is what lets the agent reach authenticated pages such as the
 * file-upload form.
 */
public class HttpEngine {

    private final AgentConfig config;
    private final AuthorizationGate gate;
    private final HttpClient client;
    private int requestCount = 0;

    public HttpEngine(AgentConfig config, AuthorizationGate gate) {
        this.config = config;
        this.gate = gate;
        CookieManager cookies = new CookieManager();
        cookies.setCookiePolicy(CookiePolicy.ACCEPT_ALL);
        this.client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();
    }

    public int requestsSent() { return requestCount; }

    /** One part of a multipart upload. */
    public static class FilePart {
        public final String field, filename, contentType;
        public final byte[] content;
        public FilePart(String field, String filename, String contentType, byte[] content) {
            this.field = field; this.filename = filename;
            this.contentType = contentType; this.content = content;
        }
    }

    /** Simple GET (used by the crawler and to fetch authenticated pages). */
    public HttpResult get(String url) {
        return send(url, "GET", null, null);
    }

    /** Plain form-encoded POST of arbitrary fields (used for login/register). */
    public HttpResult postForm(String url, Map<String, String> fields) {
        return send(url, "POST", fields, null);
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

    /** Multipart/form-data POST: text fields plus one or more file parts. */
    public HttpResult sendMultipart(String url, Map<String, String> textFields,
                                    List<FilePart> fileParts) {
        HttpResult r = new HttpResult();
        gate.assertAllowed(url);
        if (requestCount >= config.maxTotalRequests) {
            r.error = "request budget exhausted (" + config.maxTotalRequests + ")";
            return r;
        }
        politeDelay();
        requestCount++;

        String boundary = "----agentBoundary" + Long.toHexString(System.nanoTime());
        try {
            ByteArrayOutputStream body = new ByteArrayOutputStream();
            byte[] dash = ("--" + boundary + "\r\n").getBytes(StandardCharsets.UTF_8);
            if (textFields != null) {
                for (Map.Entry<String, String> e : textFields.entrySet()) {
                    body.write(dash);
                    body.write(("Content-Disposition: form-data; name=\"" + e.getKey() + "\"\r\n\r\n")
                            .getBytes(StandardCharsets.UTF_8));
                    body.write(e.getValue().getBytes(StandardCharsets.UTF_8));
                    body.write("\r\n".getBytes(StandardCharsets.UTF_8));
                }
            }
            if (fileParts != null) {
                for (FilePart fp : fileParts) {
                    body.write(dash);
                    body.write(("Content-Disposition: form-data; name=\"" + fp.field
                            + "\"; filename=\"" + fp.filename + "\"\r\n").getBytes(StandardCharsets.UTF_8));
                    body.write(("Content-Type: " + fp.contentType + "\r\n\r\n")
                            .getBytes(StandardCharsets.UTF_8));
                    body.write(fp.content);
                    body.write("\r\n".getBytes(StandardCharsets.UTF_8));
                }
            }
            body.write(("--" + boundary + "--\r\n").getBytes(StandardCharsets.UTF_8));

            HttpRequest req = HttpRequest.newBuilder()
                    .uri(URI.create(url))
                    .timeout(Duration.ofSeconds(20))
                    .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                    .POST(HttpRequest.BodyPublishers.ofByteArray(body.toByteArray()))
                    .build();

            long start = System.currentTimeMillis();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            r.responseTimeMs = System.currentTimeMillis() - start;
            r.statusCode = resp.statusCode();
            r.body = resp.body();
        } catch (Exception e) {
            r.error = e.getClass().getSimpleName() + ": " + e.getMessage();
        }
        return r;
    }

    private HttpResult send(String url, String method, Map<String, String> params, String payload) {
        HttpResult r = new HttpResult();
        r.payloadUsed = payload;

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
                gate.assertAllowed(full);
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
