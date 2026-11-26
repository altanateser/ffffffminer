package com.ffffff.spidey.runner;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.probe.SafeProbeCatalog;
import com.ffffff.spidey.testing.Fixtures;
import com.ffffff.spidey.testing.MockApp;
import com.ffffff.spidey.testing.SocketTransport;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** The safe-active probe runner over real TCP, asserting on what the server received. */
class ProbeRunnerIntegrationTest {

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

    private List<ProbeRequest> plan() {
        return SafeProbeCatalog.plan(TemplateBuilder.build(List.of(
                Fixtures.get("/public").at("127.0.0.1", app.port(), false).build(),
                Fixtures.request("POST", "/account/delete").at("127.0.0.1", app.port(), false).build())));
    }

    private ProbeRunner.Result run(Mode mode, ScopeGate scope) {
        return new ProbeRunner(new SocketTransport(), scope, audit, new MinerLog(null, 200).tagged("test"))
                .run(plan(), mode, Cancellation.none(), m -> {
                });
    }

    @Test
    @DisplayName("in safe-active mode, only read-only methods ever arrive")
    void onlyReadOnlyArrives() {
        ProbeRunner.Result result = run(Mode.SAFE_ACTIVE, url -> true);

        assertTrue(result.sent() > 0);
        for (MockApp.Seen request : app.seen()) {
            assertTrue(List.of("GET", "HEAD", "OPTIONS").contains(request.method())
                            || (request.method().equals("POST") && request.path().contains("graphql")),
                    "unexpected " + request.method() + " " + request.path());
            assertTrue(request.body().isEmpty() || request.path().contains("graphql"),
                    "a probe carried a body: " + request.body());
        }
    }

    @Test
    @DisplayName("nothing at all reaches a destructive endpoint")
    void destructiveEndpointIsUntouched() {
        run(Mode.SAFE_ACTIVE, url -> true);

        assertTrue(app.seen().stream().noneMatch(r -> r.path().contains("delete")),
                "a probe reached /account/delete");
    }

    @Test
    @DisplayName("passive mode and out-of-scope both mean silence on the wire")
    void silenceWhenNotPermitted() {
        run(Mode.PASSIVE, url -> true);
        assertTrue(app.seen().isEmpty(), "passive mode sent " + app.seen().size());

        run(Mode.SAFE_ACTIVE, url -> false);
        assertTrue(app.seen().isEmpty(), "out of scope sent " + app.seen().size());
        assertTrue(audit.countOf(SpideyAuditLog.Outcome.REFUSED) > 0);
    }

    @Test
    @DisplayName("responses are captured as observations and every request is marked")
    void observationsAndMarkers() {
        ProbeRunner.Result result = run(Mode.SAFE_ACTIVE, url -> true);

        assertEquals(result.sent(), result.observations().size());
        assertTrue(result.observations().stream()
                .anyMatch(o -> o.request().path().equals("/robots.txt") && o.status() == 200));
        assertFalse(app.seen().isEmpty());
        assertTrue(app.seen().stream().allMatch(r -> r.header("X-Spidey-Probe") != null));
    }
}
