package com.ffffff.spidey.normalize;

import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TemplateBuilderTest {

    private static List<String> paths(List<EndpointTemplate> templates) {
        return templates.stream().map(EndpointTemplate::templatePath).toList();
    }

    @Test
    @DisplayName("numeric ids collapse into one endpoint")
    void collapsesNumericIds() {
        List<EndpointTemplate> t = TemplateBuilder.build(
                Fixtures.many("/api/v2/users/*", "1", "2", "9913", "4"));

        assertEquals(1, t.size());
        assertEquals("/api/v2/users/{id}", t.get(0).templatePath());
        assertEquals(4, t.get(0).hitCount());
    }

    @Test
    @DisplayName("the cardinality rule catches worded slugs that no shape test could")
    void cardinalityCatchesSlugs() {
        List<EndpointTemplate> t = TemplateBuilder.build(
                Fixtures.many("/shop/product/*", "red-shoes", "blue-hat", "green-sock", "grey-tie",
                        "pink-bag", "teal-coat", "black-belt", "white-cap", "brown-boot"));

        assertEquals(1, t.size(), "nine distinct worded slugs are one endpoint");
        assertEquals("/shop/product/{slug}", t.get(0).templatePath());
    }

    @Test
    @DisplayName("a closed route vocabulary is left alone even at a variable position")
    void closedVocabularyStaysLiteral() {
        List<String> got = paths(TemplateBuilder.build(
                Fixtures.many("/admin/*", "users", "settings", "reports", "logs", "billing")));

        assertFalse(got.stream().anyMatch(p -> p.contains("{slug}")),
                "five admin pages are five endpoints, not one: " + got);
        assertTrue(got.contains("/admin/users"), got.toString());
    }

    @Test
    @DisplayName("root-level segments are never collapsed, however many there are")
    void rootSegmentsNeverCollapse() {
        // A brochure site: every one of these is a page the tester needs to see listed.
        List<String> got = paths(TemplateBuilder.build(
                Fixtures.many("/*", "about", "contact", "pricing", "careers", "blog",
                        "terms", "privacy", "press", "partners", "status")));

        assertEquals(10, got.size(), "ten root pages must stay ten endpoints: " + got);
        assertFalse(got.stream().anyMatch(p -> p.contains("{slug}")), got.toString());
    }

    @Test
    @DisplayName("locale prefixes survive because they sit at the root")
    void localePrefixesStayLiteral() {
        List<HttpExchange> corpus = new ArrayList<>();
        for (int i = 0; i < 10; i++) {
            corpus.addAll(Fixtures.many("/*/home", "en", "fr", "de", "es", "it",
                    "pt", "nl", "pl", "sv", "da"));
        }
        List<String> got = paths(TemplateBuilder.build(corpus));

        assertTrue(got.contains("/en/home"), got.toString());
        assertFalse(got.stream().anyMatch(p -> p.contains("{slug}")), "locales must not collapse: " + got);
    }

    @Test
    @DisplayName("API version segments are protected: finding a forgotten /v1 is the point")
    void apiVersionsStayLiteral() {
        List<String> got = paths(TemplateBuilder.build(
                Fixtures.many("/api/*/users", "v1", "v2", "v3", "v4", "v5",
                        "v6", "v7", "v8", "v9", "v10")));

        assertEquals(10, got.size(), got.toString());
        assertTrue(got.contains("/api/v1/users"), got.toString());
        assertFalse(got.stream().anyMatch(p -> p.contains("{slug}")), got.toString());
    }

    @Test
    @DisplayName("cardinality is evaluated relative to the route that reaches the segment")
    void cardinalityIsPrefixScoped() {
        List<HttpExchange> corpus = new ArrayList<>(
                Fixtures.many("/shop/product/*", "red-shoes", "blue-hat", "green-sock", "grey-tie",
                        "pink-bag", "teal-coat", "black-belt", "white-cap", "brown-boot"));
        // Same depth, different prefix, and a genuinely fixed route.
        corpus.add(Fixtures.get("/admin/settings").build());

        List<String> got = paths(TemplateBuilder.build(corpus));

        assertTrue(got.contains("/shop/product/{slug}"), got.toString());
        assertTrue(got.contains("/admin/settings"), "a different prefix must not inherit the collapse: " + got);
    }

    @Test
    @DisplayName("collapsing an outer segment lets an inner one collapse too")
    void progressiveLeftToRightCollapse() {
        List<HttpExchange> corpus = new ArrayList<>();
        // Each tenant has its own set of report names. Only after {slug} collapses at
        // position 1 do the position-3 values become siblings of each other; bucketed
        // against the original literal tenants they would each see one value and never
        // reach the threshold.
        String[] tenants = {"acme-corp", "globex-inc", "initech-ltd", "umbrella-co", "wayne-ent",
                "stark-ind", "tyrell-corp", "soylent-gp", "hooli-llc", "pied-piper"};
        String[] reports = {"q1-summary", "q2-summary", "q3-summary", "q4-summary", "annual-rollup",
                "tax-filing", "headcount-plan", "burn-rate", "churn-report", "nps-detail"};
        for (String tenant : tenants) {
            for (String report : reports) {
                corpus.add(Fixtures.get("/t/" + tenant + "/reports/" + report).build());
            }
        }

        List<String> got = paths(TemplateBuilder.build(corpus));

        assertEquals(List.of("/t/{slug}/reports/{slug}"), got);
    }

    @Test
    @DisplayName("different methods on the same path are different endpoints")
    void methodIsPartOfIdentity() {
        List<EndpointTemplate> t = TemplateBuilder.build(List.of(
                Fixtures.get("/api/users/1").build(),
                Fixtures.request("DELETE", "/api/users/2").build()));

        assertEquals(2, t.size());
        assertTrue(t.stream().anyMatch(x -> x.method().equals("DELETE") && x.stateChanging()));
    }

    @Test
    @DisplayName("parameter names are unioned across the group, not fragmented into new endpoints")
    void paramsAreUnioned() {
        List<EndpointTemplate> t = TemplateBuilder.build(List.of(
                Fixtures.get("/api/orders?page=1").build(),
                Fixtures.get("/api/orders?page=2&sort=date").build(),
                Fixtures.get("/api/orders?debug=true").build()));

        assertEquals(1, t.size(), "optional parameters must not split one endpoint into three");
        assertEquals(java.util.Set.of("debug", "page", "sort"), t.get(0).queryParams());
    }

    @Test
    @DisplayName("observations fold together: statuses, auth, content types, hit count")
    void foldsObservations() {
        List<EndpointTemplate> t = TemplateBuilder.build(List.of(
                Fixtures.get("/api/orders/1").status(200).authenticated().responseType("application/json").build(),
                Fixtures.get("/api/orders/2").status(403).responseType("application/json").build(),
                Fixtures.get("/api/orders/3").status(200).responseType("application/json").build()));

        EndpointTemplate tpl = t.get(0);
        assertEquals(3, tpl.hitCount());
        assertEquals(java.util.Set.of(200, 403), tpl.statuses());
        assertTrue(tpl.authenticated(), "auth seen on any request marks the endpoint authenticated");
        assertTrue(tpl.sawAuthzBoundary(), "a 403 means a real authz boundary exists here");
        assertTrue(tpl.hasPlaceholder());
    }

    @Test
    @DisplayName("JSON bodies contribute flattened parameter paths")
    void jsonPathsBecomeParams() {
        List<EndpointTemplate> t = TemplateBuilder.build(List.of(
                Fixtures.post("/api/users/1")
                        .json("{\"name\":\"a\",\"profile\":{\"role\":\"user\"},\"tags\":[{\"id\":1}]}")
                        .build()));

        assertEquals(java.util.Set.of("name", "profile", "profile.role", "tags", "tags[].id"),
                t.get(0).jsonPaths());
    }

    @Test
    @DisplayName("static assets are templated but flagged, not silently dropped")
    void staticAssetsFlagged() {
        List<EndpointTemplate> t = TemplateBuilder.build(List.of(
                Fixtures.get("/static/app.js").build(),
                Fixtures.get("/api/me").build()));

        assertTrue(t.stream().anyMatch(x -> x.templatePath().equals("/static/app.js") && x.isStatic()));
        assertTrue(t.stream().anyMatch(x -> x.templatePath().equals("/api/me") && !x.isStatic()));
    }

    @Test
    @DisplayName("the endpoint key is stable across runs and independent of parameters")
    void keyIsStable() {
        String a = TemplateBuilder.build(List.of(Fixtures.get("/api/orders?page=1").build()))
                .get(0).key();
        String b = TemplateBuilder.build(List.of(Fixtures.get("/api/orders?page=2&extra=1").build()))
                .get(0).key();

        assertEquals(a, b, "discovering a new optional param must not orphan the tester's notes");
    }
}
