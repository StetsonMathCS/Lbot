package agent;

import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.jsoup.nodes.Element;
import org.jsoup.select.Elements;

import java.util.ArrayList;
import java.util.List;

/**
 * Recon: fetch an authorized page and extract the input points worth testing.
 * Starts simple — forms and their fields — which covers the login/search/lookup
 * surfaces that carry most SQLi and reflected-XSS bugs. Extend later to crawl
 * links and pull GET query parameters.
 *
 * All fetching goes through the gated {@link HttpEngine}, so the crawler can
 * never reach an unauthorized host either.
 */
public class Crawler {

    private final HttpEngine engine;

    public Crawler(HttpEngine engine) {
        this.engine = engine;
    }

    /**
     * Find testable endpoints on a single page.
     * TODO: follow in-scope links to crawl multiple pages; dedupe discovered forms.
     */
    public List<Endpoint> discover(String pageUrl) {
        List<Endpoint> endpoints = new ArrayList<>();

        HttpResult page = engine.get(pageUrl); // gated inside the engine
        if (page.body == null) return endpoints;

        Document doc = Jsoup.parse(page.body, pageUrl);

        for (Element form : doc.select("form")) {
            // Resolve the form's action to an absolute URL; default to the page URL.
            String action = form.hasAttr("action")
                    ? form.absUrl("action")
                    : pageUrl;
            if (action.isEmpty()) action = pageUrl;

            String method = form.attr("method").equalsIgnoreCase("post") ? "POST" : "GET";

            List<String> params = new ArrayList<>();
            Elements inputs = form.select("input[name], textarea[name], select[name]");
            for (Element input : inputs) {
                String name = input.attr("name");
                if (!name.isEmpty() && !params.contains(name)) {
                    params.add(name);
                }
            }

            if (!params.isEmpty()) {
                Endpoint ep = new Endpoint(action, method, params, form.outerHtml());
                // Seed benign values so detection has a baseline to compare against.
                for (String p : params) ep.benignValues.put(p, "test");
                endpoints.add(ep);
            }
        }
        return endpoints;
    }
}
