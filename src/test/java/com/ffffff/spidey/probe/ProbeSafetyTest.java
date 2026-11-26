package com.ffffff.spidey.probe;

import com.ffffff.spidey.model.EndpointTemplate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The safety model, tested exhaustively.
 *
 * <p>These are the most important tests in spidEy. Everything else being wrong produces a bad
 * checklist; this being wrong sends unexpected traffic at somebody's production system during
 * a paid engagement. The policy lives in a Burp-free package specifically so it can be pinned
 * down here rather than discovered in the field.
 */
class ProbeSafetyTest {

    private static EndpointTemplate endpoint(String method, String path) {
        return new EndpointTemplate("key-" + path, method, "shop.example.com", 443, true, path,
                Set.of(), Set.of(), Set.of(), Set.of(), Set.of(), Set.of(200),
                1, false, !method.equals("GET"),
                com.ffffff.spidey.normalize.PathNormalizer.isStaticPath(path), List.of());
    }

    private static ProbeRequest probe(String method, String path) {
        return new ProbeRequest("t", "k", method, "https://shop.example.com", path,
                Map.of(), "", "test");
    }

    // ------------------------------------------------------------------ the immovable guards

    @Test
    @DisplayName("passive mode sends nothing, whatever the request")
    void passiveSendsNothing() {
        ProbeRequest harmless = probe("GET", "/robots.txt");

        assertFalse(ProbePolicy.check(harmless, Mode.PASSIVE, true).allowed());
        assertFalse(ProbePolicy.checkAttack(harmless, Mode.PASSIVE, true).allowed());
    }

    @Test
    @DisplayName("out of scope is refused in every mode, including attack mode")
    void scopeIsAbsolute() {
        ProbeRequest harmless = probe("GET", "/robots.txt");

        for (Mode mode : Mode.values()) {
            assertFalse(ProbePolicy.check(harmless, mode, false).allowed(),
                    "probe allowed out of scope in " + mode);
            assertFalse(ProbePolicy.checkAttack(harmless, mode, false).allowed(),
                    "attack allowed out of scope in " + mode);
        }
    }

    @Test
    @DisplayName("safe-active never unlocks attacks")
    void safeActiveIsNotAttack() {
        assertFalse(ProbePolicy.checkAttack(probe("POST", "/x"), Mode.SAFE_ACTIVE, true).allowed());
        assertTrue(ProbePolicy.checkAttack(probe("POST", "/x"), Mode.ATTACK, true).allowed());
    }

    // ------------------------------------------------------------------ read-only enforcement

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH", "DELETE", "TRACE", "CONNECT"})
    @DisplayName("a state-changing method is never sent as a probe")
    void refusesUnsafeMethods(String method) {
        assertFalse(ProbePolicy.check(probe(method, "/api/thing"), Mode.SAFE_ACTIVE, true).allowed(),
                method + " should not be probeable");
    }

    @ParameterizedTest
    @ValueSource(strings = {"GET", "HEAD", "OPTIONS"})
    @DisplayName("read-only methods are allowed")
    void allowsReadOnlyMethods(String method) {
        assertTrue(ProbePolicy.check(probe(method, "/api/thing"), Mode.SAFE_ACTIVE, true).allowed());
    }

    @Test
    @DisplayName("a probe carrying a value in a parameter is refused")
    void refusesPayloads() {
        assertFalse(ProbePolicy.check(probe("GET", "/search?q=../../etc/passwd"),
                Mode.SAFE_ACTIVE, true).allowed());
        assertFalse(ProbePolicy.check(new ProbeRequest("t", "k", "GET",
                        "https://shop.example.com", "/x", Map.of(), "payload=1", "test"),
                Mode.SAFE_ACTIVE, true).allowed());
    }

    @Test
    @DisplayName("GraphQL introspection is the one bodied request allowed, and only verbatim")
    void graphqlIntrospectionIsTheOnlyException() {
        ProbeRequest allowed = new ProbeRequest("g", "k", "POST", "https://shop.example.com",
                "/graphql", Map.of(), "{\"query\":\"{__typename}\"}", "introspection");
        assertTrue(ProbePolicy.check(allowed, Mode.SAFE_ACTIVE, true).allowed());

        // A mutation wearing the same shape must not slip through.
        ProbeRequest mutation = new ProbeRequest("g", "k", "POST", "https://shop.example.com",
                "/graphql", Map.of(), "{\"query\":\"mutation{deleteUser(id:1)}\"}", "no");
        assertFalse(ProbePolicy.check(mutation, Mode.SAFE_ACTIVE, true).allowed());
    }

    // ------------------------------------------------------------------ destructive paths

    @ParameterizedTest
    @ValueSource(strings = {
            "/account/delete", "/user/1/remove", "/api/cancel-subscription", "/pay",
            "/checkout", "/transfer", "/withdraw", "/refund", "/logout", "/deactivate",
            "/admin/users/purge", "/Delete", "/user_delete", "/send-email"})
    @DisplayName("a path that reads like an action is never probed, even as a GET")
    void refusesDestructivePaths(String path) {
        assertFalse(ProbePolicy.check(probe("GET", path), Mode.SAFE_ACTIVE, true).allowed(),
                path + " should be refused");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "/api/orders", "/api/v2/undeleted", "/reorder-history", "/products",
            "/api/paypal-status", "/senders", "/resetting"})
    @DisplayName("word matching does not over-block ordinary paths")
    void doesNotOverBlock(String path) {
        assertTrue(ProbePolicy.check(probe("GET", path), Mode.SAFE_ACTIVE, true).allowed(),
                path + " should be allowed; the deny-list must match words, not substrings");
    }

    // ------------------------------------------------------------------ the catalogue itself

    @Test
    @DisplayName("every probe the catalogue plans passes the policy")
    void catalogueIsSelfConsistent() {
        List<EndpointTemplate> templates = List.of(
                endpoint("GET", "/api/v2/orders/{id}"),
                endpoint("POST", "/graphql"),
                endpoint("GET", "/static/app.js"),
                endpoint("PUT", "/api/v2/users/{id}"),
                endpoint("POST", "/api/v2/checkout"));

        List<ProbeRequest> plan = SafeProbeCatalog.plan(templates);
        assertFalse(plan.isEmpty());

        for (ProbeRequest request : plan) {
            ProbePolicy.Decision decision = ProbePolicy.check(request, Mode.SAFE_ACTIVE, true);
            assertTrue(decision.allowed(),
                    "catalogue planned something the policy refuses: "
                            + request.summary() + " -> " + decision.reason());
        }
    }

    @Test
    @DisplayName("the catalogue never plans anything against a destructive endpoint")
    void catalogueSkipsDestructiveEndpoints() {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(List.of(
                endpoint("POST", "/api/v2/checkout"),
                endpoint("POST", "/account/delete")));

        assertTrue(plan.stream().noneMatch(r -> r.path().contains("checkout")),
                "planned a probe against checkout: " + SafeProbeCatalog.describe(plan));
        assertTrue(plan.stream().noneMatch(r -> r.path().contains("delete")),
                "planned a probe against a delete endpoint: " + SafeProbeCatalog.describe(plan));
    }

    @Test
    @DisplayName("regression: probes differing only in body are both planned")
    void bodyIsPartOfProbeIdentity() {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(List.of(endpoint("GET", "/graphql")));

        assertTrue(plan.stream().anyMatch(r -> r.probeId().equals("graphql-introspection")));
        assertTrue(plan.stream().anyMatch(r -> r.probeId().equals("graphql-schema")),
                "the schema query was deduplicated away as a copy of the __typename query");
    }

    @Test
    @DisplayName("host probes are planned once per host, not once per endpoint")
    void hostProbesAreDeduplicated() {
        List<EndpointTemplate> many = List.of(
                endpoint("GET", "/a"), endpoint("GET", "/b"), endpoint("GET", "/c"));
        List<ProbeRequest> plan = SafeProbeCatalog.plan(many);

        long robots = plan.stream().filter(r -> r.path().equals("/robots.txt")).count();
        assertTrue(robots == 1, "expected exactly one /robots.txt probe, got " + robots);
    }

    @Test
    @DisplayName("templated paths are made concrete with implausible values")
    void placeholdersBecomeSafeConcreteValues() {
        String path = SafeProbeCatalog.concretePath(endpoint("GET", "/users/{id}/orders/{uuid}"));

        assertFalse(path.contains("{"), path);
        assertTrue(path.contains("/0/"), "an id probe must not land on a real object: " + path);
        assertTrue(path.contains("00000000-0000-4000-8000-000000000000"), path);
    }

    @Test
    @DisplayName("a source map is probed for a .js asset and nothing else is")
    void staticAssetsOnlyGetSourcemapProbes() {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(List.of(endpoint("GET", "/static/app.js")));

        assertTrue(plan.stream().anyMatch(r -> r.path().equals("/static/app.js.map")));
        assertTrue(plan.stream().noneMatch(r -> r.method().equals("OPTIONS")),
                "a static asset does not need a method probe");
    }

    @Test
    @DisplayName("the dry-run description lists every request that would be sent")
    void describeShowsEverything() {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(List.of(endpoint("GET", "/api/v2/orders/{id}")));
        String described = SafeProbeCatalog.describe(plan);

        for (ProbeRequest request : plan) {
            assertTrue(described.contains(request.summary()),
                    "preview omitted " + request.summary() + "; a preview that hides a request is worse than none");
        }
    }
}
