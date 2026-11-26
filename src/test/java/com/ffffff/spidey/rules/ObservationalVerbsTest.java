package com.ffffff.spidey.rules;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.probe.ResponseDiff;
import com.ffffff.spidey.skill.Condition;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The verbs that read behaviour from traffic rather than names, and the diff's new checks. */
class ObservationalVerbsTest {

    private static final DefaultRegexEngine ENGINE = new DefaultRegexEngine(new MinerLog(null, 200).tagged("t"));

    private static boolean fires(String verb, String operand, HttpExchange exchange) {
        MatchContext ctx = new MatchContext(TemplateBuilder.build(List.of(exchange)).get(0), List.of(exchange));
        return Matchers.compile("t", new Condition(verb, operand), ENGINE).test(ctx).isPresent();
    }

    private static String evidence(String verb, String operand, HttpExchange exchange) {
        MatchContext ctx = new MatchContext(TemplateBuilder.build(List.of(exchange)).get(0), List.of(exchange));
        return Matchers.compile("t", new Condition(verb, operand), ENGINE).test(ctx)
                .map(e -> e.where() + " " + e.snippet()).orElse(null);
    }

    // ------------------------------------------------------------------ parameter names

    @Test
    @DisplayName("a parameter condition records every name that matched, not just the first")
    void everyMatchingName() {
        HttpExchange both = Fixtures.get("/find?q=boots&search=boots&page=2").build();
        assertEquals("request-parameter q, search", evidence("request.has_param", "search,q,query", both));
        assertEquals("request-parameter q, search", evidence("request.param_matches", "^(q|search)$", both));
        assertNull(evidence("request.has_param", "keyword", both));

        HttpExchange json = Fixtures.post("/api/items").json("{\"filter\":{\"status\":\"open\"},\"page\":1}").build();
        String paths = evidence("request.json_path_matches", "^filter", json);
        assertTrue(paths.startsWith("request-json-field "), "JSON paths have their own label: " + paths);
        assertTrue(paths.contains("filter.status") && paths.contains(", "), paths);
    }

    // ------------------------------------------------------------------ reflection

    @Test
    @DisplayName("a parameter value echoed into HTML is noticed")
    void reflectionInHtml() {
        HttpExchange page = Fixtures.get("/search?q=walking+boots").responseType("text/html")
                .responseBody("<h1>Results for walking boots</h1>").build();
        assertTrue(fires("response.reflects_param_in_html", "", page));
    }

    @Test
    @DisplayName("reflection into JSON, short values and bare numbers are not")
    void reflectionPrecision() {
        HttpExchange json = Fixtures.get("/api/search?q=walking").responseType("application/json")
                .responseBody("{\"q\":\"walking\"}").build();
        HttpExchange shortValue = Fixtures.get("/page?l=en").responseType("text/html")
                .responseBody("<html lang=en>").build();
        HttpExchange number = Fixtures.get("/list?page=2024").responseType("text/html")
                .responseBody("<p>2024 results</p>").build();

        assertFalse(fires("response.reflects_param_in_html", "", json), "JSON is not an HTML sink");
        assertFalse(fires("response.reflects_param_in_html", "", shortValue), "too short to be meaningful");
        assertFalse(fires("response.reflects_param_in_html", "", number), "a number coincides with page text");
    }

    // ------------------------------------------------------------------ redirects

    @Test
    @DisplayName("a redirect whose Location is a parameter's value is noticed")
    void redirectFollowsParam() {
        HttpExchange redirect = Fixtures.get("/go?next=/dashboard").status(302)
                .respHeader("Location", "/dashboard").build();
        assertTrue(fires("response.redirect_follows_param", "", redirect));
    }

    @Test
    @DisplayName("a redirect that merely contains a short parameter value is not")
    void redirectPrecision() {
        HttpExchange locale = Fixtures.get("/home?lang=en").status(302)
                .respHeader("Location", "/en/home").build();
        HttpExchange notRedirect = Fixtures.get("/go?next=/dashboard").status(200).build();

        assertFalse(fires("response.redirect_follows_param", "", locale), "'en' is not a destination");
        assertFalse(fires("response.redirect_follows_param", "", notRedirect), "no redirect, no finding");
    }

    // ------------------------------------------------------------------ cookies

    @Test
    @DisplayName("every Set-Cookie is checked, not just the first")
    void allCookiesChecked() {
        HttpExchange login = Fixtures.post("/login").form("u=a")
                .respHeader("Set-Cookie", "_ga=GA1.2.3; Path=/")
                .respHeader("Set-Cookie", "session=abc; Path=/; Secure; SameSite=Lax")
                .build();

        assertTrue(fires("response.cookie_missing", "HttpOnly", login),
                "the session cookie is the second header; checking only the first missed it");
        assertFalse(fires("response.cookie_missing", "Secure", login));
        assertTrue(fires("response.header", "Set-Cookie: session=", login),
                "the general header verb must also see repeated headers");
    }

    @Test
    @DisplayName("only session-looking cookies count")
    void analyticsCookiesIgnored() {
        HttpExchange tracking = Fixtures.get("/").respHeader("Set-Cookie", "_ga=GA1.2.3; Path=/").build();
        assertFalse(fires("response.cookie_missing", "HttpOnly", tracking),
                "an analytics cookie without HttpOnly is by design");
    }

    @Test
    @DisplayName("an unknown cookie attribute is a load-time error, not a silent no-match")
    void unknownAttributeRejected() {
        assertThrows(Matchers.UnknownVerbException.class, () ->
                Matchers.compile("t", new Condition("response.cookie_missing", "Secured"), ENGINE));
    }

    @Test
    @DisplayName("endpoint.tls reflects the scheme")
    void tlsPredicate() {
        HttpExchange https = Fixtures.get("/a").build();
        HttpExchange http = Fixtures.get("/a").at("127.0.0.1", 8088, false).build();
        assertTrue(fires("endpoint.tls", "", https));
        assertFalse(fires("endpoint.tls", "", http));
    }

    // ------------------------------------------------------------------ the diff's new checks

    @Test
    @DisplayName("off-site hosts are read the way a browser reads them")
    void offSiteHostParsing() {
        assertNull(ResponseDiff.offSiteHost("/dashboard"), "a path stays on site");
        assertNull(ResponseDiff.offSiteHost(""));
        assertEquals("elsewhere.example", ResponseDiff.offSiteHost("https://elsewhere.example/a"));
        assertEquals("elsewhere.example", ResponseDiff.offSiteHost("//elsewhere.example"));
        assertEquals("elsewhere.example", ResponseDiff.offSiteHost("/\\elsewhere.example"));
        assertEquals("elsewhere.example", ResponseDiff.offSiteHost("https://shop.example@elsewhere.example/"),
                "the host is what follows the userinfo");
    }

    @Test
    @DisplayName("a redirect that leaves the site is flagged even when status and body are identical")
    void offSiteRedirectFlagged() {
        var same = ResponseDiff.compare(302, 0, "", 302, 0, "", 10, 10, "/home", "/home", "");
        var away = ResponseDiff.compare(302, 0, "", 302, 0, "", 10, 10, "/home", "https://elsewhere.example/", "");
        assertFalse(same.interesting());
        assertTrue(away.interesting());
        assertTrue(away.summary().contains("elsewhere.example"), away.summary());
    }

    @Test
    @DisplayName("an inserted value coming back verbatim is flagged; one already present is not")
    void reflectionFlagged() {
        var reflected = ResponseDiff.compare(200, 100, "<p>hello</p>", 200, 104, "<p>marker-1234</p>",
                10, 10, "", "", "marker-1234");
        var alreadyThere = ResponseDiff.compare(200, 100, "<p>marker-1234</p>", 200, 100, "<p>marker-1234</p>",
                10, 10, "", "", "marker-1234");
        assertTrue(reflected.interesting());
        assertTrue(reflected.summary().contains("reflected"), reflected.summary());
        assertFalse(alreadyThere.interesting());
    }
}
