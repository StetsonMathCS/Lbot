package agent;

import java.util.List;

/**
 * Cross-site scripting (XSS) detection module.
 *
 * Detection strategy is REFLECTION with a unique canary token: send a payload
 * containing a random marker, then check whether that marker comes back in the
 * response UNENCODED (i.e. the app echoed our input into the page without
 * escaping it). Unencoded reflection of script-capable characters is the core
 * indicator of reflected XSS.
 *
 * As with the SQLi module, the goal is DETECTION (does the app reflect our
 * input unsafely?), not weaponizing a working exploit.
 */
public class XssModule implements TestModule {

    /** A unique, unlikely-to-collide marker so we know a reflection is ours. */
    private final String canary = "xq" + Long.toHexString(System.nanoTime()) + "zz";

    @Override
    public VulnType type() { return VulnType.XSS; }

    @Override
    public List<String> generatePayloads(Endpoint endpoint, String paramName) {
        // Each payload embeds the canary so detection is unambiguous. These are
        // standard reflected-XSS probes used in security training.
        return List.of(
            "<" + canary + ">",                                  // raw angle brackets
            "\"><" + canary + ">",                                // break out of an attribute
            "<img src=x onerror=" + canary + ">",                 // event-handler context
            "<script>" + canary + "</script>"                     // script context
        );
    }

    @Override
    public Detection detect(String payload, HttpResult result, HttpResult baseline) {
        if (result.failed() || result.body == null) return Detection.negative();

        String body = result.body;

        // Strongest signal: the angle-bracketed canary came back intact,
        // meaning '<' and '>' were NOT HTML-encoded.
        if (body.contains("<" + canary + ">")) {
            return new Detection(true, 0.9,
                "canary reflected unencoded (angle brackets intact): <" + canary + ">");
        }

        // Script/handler context reflected intact.
        if (body.contains("<script>" + canary)
                || body.contains("onerror=" + canary)) {
            return new Detection(true, 0.9,
                "canary reflected inside an executable context unencoded");
        }

        // Canary present but encoded (e.g. &lt;canary&gt;) -> reflected but SAFE.
        if (body.contains(canary) && !body.contains("<" + canary + ">")) {
            return new Detection(false, 0.3,
                "input reflected but HTML-encoded (likely safe): " + canary);
        }

        return Detection.negative();
    }
}
