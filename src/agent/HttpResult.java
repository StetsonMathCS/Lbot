package agent;

/** Captured response to one request, with everything the detectors need. */
public class HttpResult {
    public int statusCode;
    public String body;
    public long responseTimeMs;
    public String payloadUsed;
    public String error;      // non-null if the request itself failed

    public boolean failed() { return error != null; }
}
