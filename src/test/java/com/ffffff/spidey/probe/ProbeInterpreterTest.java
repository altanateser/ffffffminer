package com.ffffff.spidey.probe;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.persist.SidecarStore;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ProbeInterpreterTest {

    private static final RuleEngine ENGINE = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));

    private static ProbeObservation obs(String probeId, String method, String path, String endpointKey,
                                        int status, String type, String body, Map<String, String> headers) {
        ProbeRequest request = new ProbeRequest(probeId, endpointKey, method, "https://shop.example.com",
                path, Map.of(), "", "test");
        return new ProbeObservation(request, status, type, body.length(), headers, body);
    }

    private static ProbeObservation path(String probeId, String path, int status, String type, String body) {
        return obs(probeId, "GET", path, "k", status, type, body, Map.of());
    }

    /** Runs the two-step flow the context runs: evidence into the corpus, then interpret. */
    private static ProbeInterpreter.Interpretation interpret(List<HttpExchange> traffic, List<ProbeObservation> observations) {
        List<HttpExchange> corpus = new ArrayList<>(traffic);
        corpus.addAll(ProbeInterpreter.evidence(observations));
        return ProbeInterpreter.interpret(observations, ENGINE.analyze(corpus));
    }

    private static boolean confirmed(ProbeInterpreter.Interpretation in, String skill, String test) {
        return in.verdicts().stream().anyMatch(v -> v.status() == ItemStatus.CONFIRMED
                && v.skillId().equals(skill) && v.testId().equals(test));
    }

    @Test
    @DisplayName("a single-page app's HTML shell on /.env is not an exposed file")
    void spaShellIsNotExposure() {
        String shell = "<!doctype html><html><div id=root></div><script src=/app.js></script></html>";
        ProbeObservation env = path("dotenv", "/.env", 200, "text/html", shell);
        ProbeObservation git = path("git-head", "/.git/HEAD", 200, "text/html", shell);

        assertFalse(ProbeInterpreter.isPositive(env), "status 200 alone proves nothing");
        assertFalse(ProbeInterpreter.isPositive(git));
        ProbeInterpreter.Interpretation in = interpret(List.of(), List.of(env, git));
        assertTrue(in.verdicts().isEmpty(), "no verdict may come from a catch-all page: " + in.verdicts());
    }

    @Test
    @DisplayName("a real env file is confirmed - and its values never leave the interpreter")
    void envFileConfirmedWithoutValues() {
        ProbeObservation env = path("dotenv", "/.env", 200, "text/plain",
                "APP_KEY=super-secret-value\nDB_PASSWORD=hunter2\n# comment\n");

        List<HttpExchange> evidence = ProbeInterpreter.evidence(List.of(env));
        assertEquals(1, evidence.size());
        assertFalse(evidence.get(0).responseBody().contains("super-secret-value"),
                "spidEy proves the file is readable; it has no business keeping the secrets");
        assertFalse(evidence.get(0).responseBody().contains("hunter2"));

        ProbeInterpreter.Interpretation in = interpret(List.of(), List.of(env));
        assertTrue(confirmed(in, "exposed-files", "env-and-config"), in.verdicts().toString());
        String note = in.verdicts().stream().filter(v -> v.testId().equals("env-and-config"))
                .findFirst().orElseThrow().note();
        assertTrue(note.contains("APP_KEY") && note.contains("DB_PASSWORD"), "names are useful: " + note);
        assertFalse(note.contains("hunter2"), "values are not: " + note);
    }

    @Test
    @DisplayName("__typename proves GraphQL, never introspection; only the schema query decides that")
    void typenameIsNotIntrospection() {
        HttpExchange gql = Fixtures.post("/graphql").json("{\"query\":\"{me{id}}\"}").build();
        AnalysisResult result = ENGINE.analyze(List.of(gql));
        String key = result.templates().get(0).key();

        ProbeObservation typename = obs("graphql-introspection", "POST", "/graphql", key, 200,
                "application/json", "{\"data\":{\"__typename\":\"Query\"}}", Map.of());
        ProbeInterpreter.Interpretation onlyTypename = ProbeInterpreter.interpret(List.of(typename), result);
        assertFalse(confirmed(onlyTypename, "graphql", "introspection"),
                "__typename answers even with introspection disabled");

        ProbeObservation refused = obs("graphql-schema", "POST", "/graphql", key, 400, "application/json",
                "{\"errors\":[{\"message\":\"GraphQL introspection is not allowed\"}]}", Map.of());
        ProbeInterpreter.Interpretation disabled = ProbeInterpreter.interpret(List.of(refused), result);
        assertTrue(disabled.verdicts().stream().anyMatch(v -> v.testId().equals("introspection")
                && v.status() == ItemStatus.NOT_APPLICABLE), disabled.verdicts().toString());
        assertTrue(disabled.verdicts().stream().noneMatch(v -> v.testId().equals("introspection-alt-method")),
                "a refused POST says nothing about the GET and form-encoded bypasses, which stay open");

        ProbeObservation schema = obs("graphql-schema", "POST", "/graphql", key, 200, "application/json",
                "{\"data\":{\"__schema\":{\"types\":[{\"name\":\"Query\"},{\"name\":\"User\"}]}}}", Map.of());
        assertTrue(confirmed(ProbeInterpreter.interpret(List.of(schema), result), "graphql", "introspection"));
    }

    @Test
    @DisplayName("CORS: reflection confirms; non-reflection rules out only the arbitrary-origin claim")
    void corsVerdicts() {
        HttpExchange api = Fixtures.get("/api/me").respHeader("Access-Control-Allow-Origin", "https://app.example.com").build();
        AnalysisResult result = ENGINE.analyze(List.of(api));
        String key = result.templates().get(0).key();

        ProbeObservation reflected = obs("cors-reflection", "GET", "/api/me", key, 200, "application/json", "{}",
                Map.of("Access-Control-Allow-Origin", SafeProbeCatalog.PROBE_ORIGIN,
                        "Access-Control-Allow-Credentials", "true"));
        ProbeInterpreter.Interpretation yes = ProbeInterpreter.interpret(List.of(reflected), result);
        assertTrue(confirmed(yes, "cors", "origin-reflection"));
        assertTrue(yes.verdicts().get(0).note().contains("with Access-Control-Allow-Credentials: true"));

        ProbeObservation fixed = obs("cors-reflection", "GET", "/api/me", key, 200, "application/json", "{}",
                Map.of("Access-Control-Allow-Origin", "https://app.example.com"));
        ProbeInterpreter.Interpretation no = ProbeInterpreter.interpret(List.of(fixed), result);
        assertTrue(no.verdicts().stream().anyMatch(v -> v.testId().equals("origin-reflection")
                && v.status() == ItemStatus.NOT_APPLICABLE));
        assertTrue(no.verdicts().stream().noneMatch(v -> v.testId().equals("null-origin")
                        || v.testId().equals("prefix-suffix-match")),
                "an arbitrary origin not reflecting says nothing about null or suffix-matched origins");
    }

    @Test
    @DisplayName("an OpenAPI document yields the operations nobody has browsed, matched by shape")
    void undocumentedOperations() {
        // Same site as the probe. Operations are compared per origin: another host's traffic
        // says nothing about which of this API's routes have been visited.
        HttpExchange seen = Fixtures.get("/api/users/42").host("shop.example.com").build();
        ProbeObservation doc = path("openapi-json", "/openapi.json", 200, "application/json",
                "{\"openapi\":\"3.0.0\",\"paths\":{\"/api/users/{userId}\":{\"get\":{},\"delete\":{}},"
                        + "\"/api/admin/export\":{\"get\":{}}}}");

        ProbeInterpreter.Interpretation in = interpret(List.of(seen), List.of(doc));
        ChecklistItem lead = in.leads().stream().filter(l -> l.testId().equals("documented-but-unseen"))
                .findFirst().orElseThrow();
        List<String> ops = lead.payloads().stream().map(p -> p.value()).toList();

        assertTrue(ops.contains("GET /api/admin/export"), ops.toString());
        assertTrue(ops.contains("DELETE /api/users/{userId}"), ops.toString());
        assertFalse(ops.contains("GET /api/users/{userId}"),
                "{userId} in the document and {id} in the traffic are the same route: " + ops);
    }

    @Test
    @DisplayName("verdicts never override the tester, and re-applying them changes nothing")
    void verdictsRespectTheTester() {
        HttpExchange api = Fixtures.get("/api/me").respHeader("Access-Control-Allow-Origin", "x").build();
        AnalysisResult result = ENGINE.analyze(List.of(api));
        String key = result.templates().get(0).key();
        ProbeInterpreter.Verdict confirm = new ProbeInterpreter.Verdict(key, "cors", "origin-reflection",
                ItemStatus.CONFIRMED, "reflected");
        String id = confirm.itemId();

        Map<String, SidecarStore.UserState> fresh = SidecarStore.applyVerdicts(result.checklist(),
                List.of(confirm), Map.of(), Instant.EPOCH);
        assertEquals(ItemStatus.CONFIRMED, fresh.get(id).status());
        assertTrue(fresh.get(id).notes().startsWith("[spidEy probe] reflected"));

        Map<String, SidecarStore.UserState> marked = new HashMap<>();
        marked.put(id, new SidecarStore.UserState(ItemStatus.FALSE_POSITIVE, "my call", Instant.EPOCH));
        assertTrue(SidecarStore.applyVerdicts(result.checklist(), List.of(confirm), marked, Instant.EPOCH).isEmpty(),
                "a tester's verdict is never overwritten by a probe's");

        Map<String, SidecarStore.UserState> once = new HashMap<>(fresh);
        once.putAll(SidecarStore.applyVerdicts(result.checklist(), List.of(
                new ProbeInterpreter.Verdict(key, "cors", "origin-reflection", null, "note only")), Map.of(), Instant.EPOCH));
        Map<String, SidecarStore.UserState> twice = new HashMap<>(once);
        twice.putAll(SidecarStore.applyVerdicts(result.checklist(), List.of(
                new ProbeInterpreter.Verdict(key, "cors", "origin-reflection", null, "note only")), once, Instant.EPOCH));
        assertEquals(once.get(id).notes(), twice.get(id).notes(), "re-running probes must not stack notes");
    }
}
