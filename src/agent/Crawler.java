package agent;

import java.net.URI;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

// NOTE: this crawler can follow same-host links (depth-bounded) so forms behind
// the nav — login, register, booking — are discovered, not just forms on the
// landing page. Link-following is OFF by default (followLinks=false) because on
// a *secure* target the current SQLi/XSS modules produce false positives on
// login/register (escaped attribute reflection; flash-message length deltas).
// Turn it on only against an intentionally-vulnerable target, or after the
// detection modules' precision has been tightened.

/**
 * Recon: fetch an authorized page and extract the input points worth testing.
 * Starts simple — forms and their fields — which covers the login/register/
 * booking surfaces that carry most SQLi and reflected-XSS bugs.
 *
 * Deliberately dependency-free: form parsing is done with the standard-library
 * regex engine so the whole agent compiles and runs with plain {@code javac} /
 * {@code java}, no Gradle or Jsoup required. HTML regex parsing is crude but
 * sufficient for the small, well-formed forms this tool targets.
 *
 * All fetching goes through the gated {@link HttpEngine}, so the crawler can
 * never reach an unauthorized host either.
 */
public class Crawler {

    private static final Pattern FORM =
            Pattern.compile("<form\\b([^>]*)>(.*?)</form>", Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern ACTION =
            Pattern.compile("action\\s*=\\s*[\"']([^\"']*)[\"']", Pattern.CASE_INSENSITIVE);
    private static final Pattern METHOD =
            Pattern.compile("method\\s*=\\s*[\"']([^\"']*)[\"']", Pattern.CASE_INSENSITIVE);
    private static final Pattern FIELD =
            Pattern.compile("<(?:input|textarea|select)\\b[^>]*\\bname\\s*=\\s*[\"']([^\"']+)[\"']",
                    Pattern.CASE_INSENSITIVE | Pattern.DOTALL);
    private static final Pattern HREF =
            Pattern.compile("href\\s*=\\s*[\"']([^\"'#]+)[\"']", Pattern.CASE_INSENSITIVE);

    /** How many same-host pages to visit at most (keeps the footprint bounded). */
    private static final int MAX_PAGES = 25;

    private final HttpEngine engine;
    /** When false, only the start page is parsed (no link-following). */
    private final boolean followLinks;

    public Crawler(HttpEngine engine) {
        this(engine, false);
    }

    public Crawler(HttpEngine engine, boolean followLinks) {
        this.engine = engine;
        this.followLinks = followLinks;
    }

    /**
     * Find testable endpoints, following same-host links from the start page so
     * the forms behind the nav (login, register, booking) are discovered too,
     * not just the forms on the landing page. Endpoints are de-duplicated by
     * method + url + parameter set.
     */
    public List<Endpoint> discover(String startUrl) {
        List<Endpoint> endpoints = new ArrayList<>();
        Set<String> seenKeys = new LinkedHashSet<>();   // endpoint dedupe keys
        Set<String> visited = new LinkedHashSet<>();    // pages already fetched
        Deque<String> frontier = new ArrayDeque<>();
        frontier.add(startUrl);
        String startHost = hostOf(startUrl);

        while (!frontier.isEmpty() && visited.size() < MAX_PAGES) {
            String pageUrl = frontier.poll();
            if (!visited.add(pageUrl)) continue;

            HttpResult page = engine.get(pageUrl); // gated inside the engine
            if (page.body == null) continue;

            // Collect forms on this page.
            Matcher fm = FORM.matcher(page.body);
            while (fm.find()) {
                String attrs = fm.group(1);
                String inner = fm.group(2);

                Matcher am = ACTION.matcher(attrs);
                String action = am.find() ? resolve(pageUrl, am.group(1)) : pageUrl;
                if (action.isEmpty()) action = pageUrl;

                Matcher mm = METHOD.matcher(attrs);
                String method = (mm.find() && mm.group(1).equalsIgnoreCase("post")) ? "POST" : "GET";

                Set<String> params = new LinkedHashSet<>();
                Matcher pm = FIELD.matcher(inner);
                while (pm.find()) params.add(pm.group(1));

                if (!params.isEmpty()) {
                    String key = method + " " + action + " " + params;
                    if (seenKeys.add(key)) {
                        List<String> plist = new ArrayList<>(params);
                        Endpoint ep = new Endpoint(action, method, plist, fm.group());
                        for (String p : plist) ep.benignValues.put(p, "test");
                        endpoints.add(ep);
                    }
                }
            }

            // Queue same-host links for one more level of discovery.
            if (!followLinks) continue;
            Matcher hm = HREF.matcher(page.body);
            while (hm.find()) {
                String next = resolve(pageUrl, hm.group(1));
                if (next.startsWith("http") && hostOf(next).equals(startHost)
                        && !visited.contains(next)) {
                    frontier.add(stripFragment(next));
                }
            }
        }
        return endpoints;
    }

    private String hostOf(String url) {
        try { return URI.create(url).getHost() == null ? "" : URI.create(url).getHost(); }
        catch (Exception e) { return ""; }
    }

    private String stripFragment(String url) {
        int i = url.indexOf('#');
        return i >= 0 ? url.substring(0, i) : url;
    }

    /** Resolve a possibly-relative form action against the page URL. */
    private String resolve(String pageUrl, String action) {
        if (action == null || action.isEmpty()) return pageUrl;
        try {
            return URI.create(pageUrl).resolve(action).toString();
        } catch (Exception e) {
            return action;
        }
    }
}
