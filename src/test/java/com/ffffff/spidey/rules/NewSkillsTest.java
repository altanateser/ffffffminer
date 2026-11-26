package com.ffffff.spidey.rules;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The second batch of built-in skills: each fires on the traffic it describes and stays quiet
 * on the traffic that only looks like it.
 */
class NewSkillsTest {

    private static final SkillLoader.Loaded PACK = SkillLoader.loadBuiltIns();
    private static final RuleEngine ENGINE = RuleEngine.compile(PACK.skills(),
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));

    private static Set<String> skills(HttpExchange... traffic) {
        return ENGINE.analyze(List.of(traffic)).surfaces().stream()
                .map(Surface::skillId).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("every built-in skill parses and compiles - none is skipped quietly")
    void everyBuiltInLoads() {
        assertTrue(PACK.failures().isEmpty(), "parse failures: " + PACK.failures());
        assertTrue(ENGINE.skipped().isEmpty(), "compile failures: " + ENGINE.skipped());
        Set<String> ids = PACK.skills().stream().map(s -> s.id()).collect(Collectors.toSet());
        for (String id : List.of("session-cookies",
                "clickjacking", "missing-nosniff", "verbose-errors", "open-redirect", "auth-flows",
                "oauth-oidc", "host-header")) {
            assertTrue(ids.contains(id), "missing built-in " + id);
        }
    }

    @Test
    @DisplayName("every payload in the new skills says where it goes and what to look for")
    void newPayloadsAreExplained() {
        Set<String> fresh = Set.of("session-cookies",
                "clickjacking", "missing-nosniff", "verbose-errors", "open-redirect", "auth-flows",
                "oauth-oidc", "host-header");
        PACK.skills().stream().filter(s -> fresh.contains(s.id())).forEach(skill ->
                skill.checklist().forEach(test -> {
                    for (Payload p : test.payloads()) {
                        assertFalse(p.where().isBlank(), skill.id() + "/" + p.name() + " has no where");
                        assertFalse(p.expect().isBlank(), skill.id() + "/" + p.name() + " has no expect");
                    }
                }));
    }

    private static Set<String> cookieTests(HttpExchange exchange) {
        return ENGINE.analyze(List.of(exchange)).checklist().stream()
                .filter(i -> i.skillId().equals("session-cookies"))
                .map(i -> i.testId()).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("session cookies: one item per missing attribute, none for analytics cookies")
    void sessionCookies() {
        HttpExchange bare = Fixtures.post("/login").form("u=a&p=b")
                .respHeader("Set-Cookie", "sessionid=abc123; Path=/").build();
        assertEquals(Set.of("no-secure-flag", "no-httponly-flag", "no-samesite"), cookieTests(bare));

        HttpExchange onlyLax = Fixtures.post("/login").form("u=a&p=b")
                .respHeader("Set-Cookie", "sessionid=abc123; Path=/; Secure; HttpOnly").build();
        assertEquals(Set.of("no-samesite"), cookieTests(onlyLax), "only the attribute that is missing");

        HttpExchange hardened = Fixtures.post("/login").form("u=a&p=b")
                .respHeader("Set-Cookie", "sessionid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax").build();
        assertFalse(skills(hardened).contains("session-cookies"));

        HttpExchange analytics = Fixtures.get("/").respHeader("Set-Cookie", "_ga=GA1.2.3; Path=/").build();
        assertFalse(skills(analytics).contains("session-cookies"), "an analytics cookie is readable by design");

        HttpExchange plaintext = Fixtures.post("/login").form("u=a&p=b").at("127.0.0.1", 8088, false)
                .respHeader("Set-Cookie", "sessionid=abc123; HttpOnly; SameSite=Lax").build();
        assertFalse(skills(plaintext).contains("session-cookies"),
                "on a plaintext site only Secure is missing, which is ruled out - so no empty group either");
    }

    @Test
    @DisplayName("clickjacking: a logged-in page with no framing policy, not one with frame-ancestors")
    void clickjacking() {
        assertTrue(skills(Fixtures.get("/account").authenticated().responseType("text/html")
                .responseBody("<html>settings</html>").build()).contains("clickjacking"));
        assertFalse(skills(Fixtures.get("/account").authenticated().responseType("text/html")
                .respHeader("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
                .responseBody("<html>settings</html>").build()).contains("clickjacking"));
        assertFalse(skills(Fixtures.get("/account").authenticated().responseType("text/html")
                .respHeader("X-Frame-Options", "DENY").build()).contains("clickjacking"));
        assertFalse(skills(Fixtures.get("/about").responseType("text/html").build()).contains("clickjacking"),
                "a public page has no session to hijack");
    }

    @Test
    @DisplayName("verbose errors: a stack trace in a page fires, the same words in a script do not")
    void verboseErrors() {
        assertTrue(skills(Fixtures.get("/api/orders/x").status(500).responseType("text/html")
                .responseBody("Traceback (most recent call last):\n  File \"app.py\", line 3").build())
                .contains("verbose-errors"));
        assertTrue(skills(Fixtures.get("/search?q=a").status(500).responseType("text/html")
                .responseBody("at com.shop.Search.run(Search.java:42)").build()).contains("verbose-errors"));
        assertFalse(skills(Fixtures.get("/app/main").responseType("application/javascript")
                .responseBody("// Traceback (most recent call last) handling").build()).contains("verbose-errors"));
        assertFalse(skills(Fixtures.get("/api/orders/1").responseType("application/json")
                .responseBody("{\"error\":\"not found\"}").build()).contains("verbose-errors"));
    }

    @Test
    @DisplayName("open redirect: a Location built from a parameter, or a destination-named parameter")
    void openRedirect() {
        HttpExchange observed = Fixtures.get("/logout?next=/home").status(302)
                .respHeader("Location", "https://shop.example.com/home").build();
        assertTrue(skills(observed).contains("open-redirect"));
        assertTrue(skills(Fixtures.get("/login?returnTo=%2Fdashboard").build()).contains("open-redirect"));
        assertFalse(skills(Fixtures.get("/search?q=shoes&page=2").build()).contains("open-redirect"));
        assertFalse(skills(Fixtures.get("/proxy?url=https://a.example").build()).contains("open-redirect"),
                "url= is left to the SSRF skill");
    }

    @Test
    @DisplayName("auth flows: login and reset posts, not every POST")
    void authFlows() {
        assertTrue(skills(Fixtures.post("/login").form("user=a&password=b").build()).contains("auth-flows"));
        assertTrue(skills(Fixtures.post("/api/v2/password/forgot").json("{\"email\":\"a@b.c\"}").build())
                .contains("auth-flows"));
        assertFalse(skills(Fixtures.post("/api/v2/cart").json("{\"item\":1}").build()).contains("auth-flows"));
        assertFalse(skills(Fixtures.get("/login").build()).contains("auth-flows"), "the form page, not the post");
    }

    @Test
    @DisplayName("OAuth: authorize requests and redirect_uri, not an ordinary callback parameter")
    void oauth() {
        assertTrue(skills(Fixtures.get("/oauth/authorize?client_id=web&redirect_uri=https%3A%2F%2Fapp%2Fcb"
                + "&response_type=code&state=x").build()).contains("oauth-oidc"));
        assertTrue(skills(Fixtures.get("/.well-known/openid-configuration").responseType("application/json")
                .build()).contains("oauth-oidc"));
        assertFalse(skills(Fixtures.get("/api/v2/me").authenticated().build()).contains("oauth-oidc"));
    }

    @Test
    @DisplayName("host header: reset flows and absolute redirects, not ordinary pages")
    void hostHeader() {
        assertTrue(skills(Fixtures.post("/password/reset").form("email=a%40b.c").build()).contains("host-header"));
        assertTrue(skills(Fixtures.get("/go").status(302).respHeader("Location", "https://shop.example.com/x")
                .build()).contains("host-header"));
        assertFalse(skills(Fixtures.get("/go").status(302).respHeader("Location", "/x").build())
                .contains("host-header"), "a relative redirect is not built from Host");
        assertFalse(skills(Fixtures.get("/api/v2/me").authenticated().build()).contains("host-header"));
    }

    @Test
    @DisplayName("nosniff: logged-in HTML and JSON without the header")
    void nosniff() {
        assertTrue(skills(Fixtures.get("/api/v2/me").authenticated().responseType("application/json")
                .responseBody("{}").build()).contains("missing-nosniff"));
        assertFalse(skills(Fixtures.get("/api/v2/me").authenticated().responseType("application/json")
                .respHeader("X-Content-Type-Options", "nosniff").build()).contains("missing-nosniff"));
        assertEquals(Set.of(), skills(Fixtures.get("/logo.png").responseType("image/png").build()).stream()
                .filter(s -> s.equals("missing-nosniff")).collect(Collectors.toSet()));
    }
}
