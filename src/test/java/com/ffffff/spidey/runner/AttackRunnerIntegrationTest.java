package com.ffffff.spidey.runner;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.testing.Fixtures;
import com.ffffff.spidey.testing.MockApp;
import com.ffffff.spidey.testing.SocketTransport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The attack runner, end to end over real TCP against a local authenticated API.
 *
 * <p>These assert on what the <em>server received</em>, not on what the planner says it built.
 * The original runner passed its unit tests and still dropped the session from every request;
 * only the receiving end can catch that.
 */
class AttackRunnerIntegrationTest {

    private MockApp app;
    private SpideyAuditLog audit;

    @BeforeEach
    void start() throws Exception {
        app = new MockApp();
        audit = new SpideyAuditLog();
    }

    @AfterEach
    void stop() {
        app.close();
    }

    private AttackRunner runner(ScopeGate scope) {
        return new AttackRunner(new SocketTransport(), scope, audit, new MinerLog(null, 200).tagged("test"));
    }

    private HttpExchange observedGet() {
        return Fixtures.get("/api/users/8821?fields=name&lang=en")
                .at("127.0.0.1", app.port(), false)
                .reqHeader("Cookie", "session=valid")
                .reqHeader("Accept", "application/json")
                .build();
    }

    private HttpExchange observedPut() {
        return Fixtures.request("PUT", "/api/users/8821")
                .at("127.0.0.1", app.port(), false)
                .reqHeader("Cookie", "session=valid")
                .json("{\"name\":\"Al\",\"email\":\"al@example.com\",\"price\":49.99}")
                .build();
    }

    private static EndpointTemplate template(HttpExchange exchange) {
        // Several ids, so the normalizer templates the path the way it would on real traffic.
        return TemplateBuilder.build(List.of(exchange)).get(0);
    }

    private static ChecklistItem item(String skill, Payload... payloads) {
        return new ChecklistItem("i", "s", "k", skill, "t", "Test", "", 4, 1.0, 1, 5.0,
                ItemStatus.TODO, Origin.SKILL_RULE, List.of(payloads), List.of(), List.of(), "",
                Instant.EPOCH);
    }

    private AttackRunner.Result run(ChecklistItem item, HttpExchange observed, Mode mode, ScopeGate scope) {
        AttackPlanner.Plan plan = AttackPlanner.plan(item, template(observed), observed);
        return runner(scope).run(plan, mode, Cancellation.none(), message -> {
        });
    }

    @Test
    @DisplayName("every request, baseline included, carries the observed session")
    void sessionIsCarried() {
        AttackRunner.Result result = run(item("sqli", Payload.of("quote", "'")),
                observedGet(), Mode.ATTACK, url -> true);

        assertFalse(app.seen().isEmpty());
        for (MockApp.Seen request : app.seen()) {
            assertEquals("session=valid", request.header("Cookie"),
                    "request arrived without the session: " + request.path() + "?" + request.query());
        }
        assertTrue(result.rows().stream().noneMatch(r -> r.status() == 401),
                "no payload should have been bounced to the login wall");
    }

    @Test
    @DisplayName("the real object id is kept, and so is every other parameter")
    void observedRequestIsPreserved() {
        run(item("sqli", Payload.of("quote", "'")), observedGet(), Mode.ATTACK, url -> true);

        // The {id} segment is itself an insertion point, so one request legitimately carries the
        // payload there. Every other request must address the object that was actually browsed.
        List<MockApp.Seen> notTargetingPath = app.seen().stream()
                .filter(r -> !r.path().contains("%27")).toList();
        assertEquals(app.seen().size() - 1, notTargetingPath.size(),
                "exactly one request should carry the payload in the path");
        for (MockApp.Seen request : notTargetingPath) {
            assertEquals("/api/users/8821", request.path(), "the browsed object, not a placeholder");
        }
        assertEquals("/api/users/8821", app.seen().get(0).path(), "the baseline is the browsed object");
        MockApp.Seen intoFields = app.seen().stream()
                .filter(r -> r.query().startsWith("fields=%27")).findFirst().orElseThrow();
        assertTrue(intoFields.query().contains("lang=en"),
                "the parameter not under test must survive untouched: " + intoFields.query());
    }

    @Test
    @DisplayName("a payload that triggers an error is flagged against the baseline")
    void detectsDifference() {
        AttackRunner.Result result = run(item("sqli", Payload.of("quote", "'")),
                observedGet(), Mode.ATTACK, url -> true);

        List<AttackRunner.Row> flagged = result.interesting();
        assertFalse(flagged.isEmpty(), "the SQL error must be noticed: " + result.note());
        AttackRunner.Row row = flagged.stream()
                .filter(r -> r.request().reason().contains("fields")).findFirst().orElseThrow();
        assertEquals(500, row.status());
        assertTrue(row.verdict().summary().contains("sql syntax"), row.verdict().summary());
    }

    @Test
    @DisplayName("relative ids are resolved against the observed one")
    void relativeIdsResolve() {
        run(item("idor-bola", Payload.of("adjacent", "id+1"), Payload.of("adjacent", "id-1")),
                observedGet(), Mode.ATTACK, url -> true);

        List<String> paths = app.seen().stream().map(MockApp.Seen::path).toList();
        assertTrue(paths.contains("/api/users/8822"), paths.toString());
        assertTrue(paths.contains("/api/users/8820"), paths.toString());
    }

    @Test
    @DisplayName("a mass-assignment field is added to the full observed body, typed")
    void memberIsAddedToTheRealBody() {
        AttackRunner.Result result = run(item("mass-assignment", Payload.of("admin flag", "\"is_admin\": true")),
                observedPut(), Mode.ATTACK, url -> true);

        MockApp.Seen added = app.seen().stream()
                .filter(r -> r.body().contains("is_admin")).findFirst().orElseThrow();
        assertTrue(added.body().contains("\"name\":\"Al\""), "the original fields must stay: " + added.body());
        assertTrue(added.body().contains("\"is_admin\":true"),
                "a boolean, not the string \"true\": " + added.body());
        assertFalse(result.interesting().isEmpty(), "the echoed field changes the response");
    }

    @Test
    @DisplayName("a numeric payload goes into a numeric JSON field as a number")
    void jsonValuesAreTyped() {
        run(item("business-logic", Payload.of("zero", "0")), observedPut(), Mode.ATTACK, url -> true);

        assertTrue(app.seen().stream().anyMatch(r -> r.body().contains("\"price\":0")),
                app.seen().stream().map(MockApp.Seen::body).toList().toString());
    }

    @Test
    @DisplayName("an expired session is reported, not presented as a clean result")
    void expiredSessionIsCalledOut() {
        app.expireSessions();
        AttackRunner.Result result = run(item("sqli", Payload.of("quote", "'")),
                observedGet(), Mode.ATTACK, url -> true);

        assertTrue(result.note().contains("session"),
                "a run where everything hit the login wall must say so: " + result.note());
    }

    @Test
    @DisplayName("out of scope: nothing reaches the server at all")
    void scopeIsEnforcedOnTheWire() {
        AttackRunner.Result result = run(item("sqli", Payload.of("quote", "'")),
                observedGet(), Mode.ATTACK, url -> false);

        assertTrue(app.seen().isEmpty(), "the server received " + app.seen().size() + " request(s)");
        assertEquals(0, result.sent());
        assertTrue(audit.countOf(SpideyAuditLog.Outcome.REFUSED) > 0, "and the refusal is logged");
    }

    @Test
    @DisplayName("outside attack mode: nothing reaches the server at all")
    void modeIsEnforcedOnTheWire() {
        for (Mode mode : List.of(Mode.PASSIVE, Mode.SAFE_ACTIVE)) {
            app.clearSeen();
            run(item("sqli", Payload.of("quote", "'")), observedGet(), mode, url -> true);
            assertTrue(app.seen().isEmpty(), mode + " let a request through");
        }
    }

    @Test
    @DisplayName("a placeholder meant for a human is never sent literally")
    void humanPlaceholdersAreNotSent() {
        AttackPlanner.Plan plan = AttackPlanner.plan(
                item("idor-bola", Payload.of("other tenant", "{victim}"), Payload.of("quote", "'")),
                template(observedGet()), observedGet());

        assertTrue(plan.requests().stream().noneMatch(r -> r.url().contains("victim")));
        assertTrue(plan.warning().contains("need a human"), plan.warning());
    }

    @Test
    @DisplayName("every request carries spidEy's marker, so it is identifiable in Burp's history")
    void requestsAreMarked() {
        run(item("sqli", Payload.of("quote", "'")), observedGet(), Mode.ATTACK, url -> true);

        assertTrue(app.seen().stream().allMatch(r -> r.header("X-Spidey-Attack") != null));
    }
}
