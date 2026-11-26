package com.ffffff.spidey.lab;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.live.LiveCorpus;
import com.ffffff.spidey.live.LiveSession;
import com.ffffff.spidey.live.LiveUpdate;
import com.ffffff.spidey.llm.AiAnalyzer;
import com.ffffff.spidey.llm.LlmModel;
import com.ffffff.spidey.llm.LocalHttp;
import com.ffffff.spidey.llm.OllamaClient;
import com.ffffff.spidey.llm.Redactor;
import com.ffffff.spidey.llm.SurfacePacker;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbeInterpreter;
import com.ffffff.spidey.probe.ProbeObservation;
import com.ffffff.spidey.probe.SafeProbeCatalog;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.Exemplars;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.runner.AttackRunner;
import com.ffffff.spidey.runner.ProbeRunner;
import com.ffffff.spidey.runner.SpideyAuditLog;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.SocketTransport;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * All three features, end to end, against the lab over real TCP: live mapping as it is browsed,
 * safe probes read back into the checklist, the attack runner, and the local-model pass.
 */
class LabEndToEndTest {

    private static final MinerLog.Tagged LOG = new MinerLog(null, 500).tagged("lab");
    private static final RuleEngine ENGINE = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
            new DefaultRegexEngine(LOG));

    /** What browsing the lab must surface, before any probe runs. */
    private static final Set<String> EXPECTED_FROM_BROWSING = Set.of(
            "rest-api", "idor-bola", "file-upload", "csrf", "business-logic", "path-traversal",
            "ssrf", "graphql", "jwt", "mass-assignment", "csp-weakness", "server-banner");

    private static SpideyLab lab;

    @BeforeAll
    static void start() throws Exception {
        lab = new SpideyLab(0);
    }

    @AfterAll
    static void stop() {
        lab.close();
    }

    private static List<HttpExchange> browse() {
        return new LabBrowser(lab.origin(), e -> {
        }).fullSession();
    }

    private static void await(java.util.function.BooleanSupplier c, String what) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (!c.getAsBoolean()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("timed out: " + what);
            }
            Thread.sleep(25);
        }
    }

    // ------------------------------------------------------------------ feature 1: live mode

    @Test
    @DisplayName("live mode maps the lab while it is being browsed, announcing each surface once")
    void liveModeMapsTheLab() throws Exception {
        LiveCorpus corpus = new LiveCorpus();
        List<LiveUpdate> updates = new CopyOnWriteArrayList<>();
        List<Throwable> errors = new CopyOnWriteArrayList<>();
        try (LiveSession session = new LiveSession(() -> corpus, ENGINE::analyze, HttpExchange::inScope,
                updates::add, errors::add, AnalysisResult.empty(), Duration.ofMillis(120), Duration.ofSeconds(2))) {
            session.start();
            LabBrowser browser = new LabBrowser(lab.origin(), session::offer);

            // Browse in phases with pauses, as a person would - each phase should become an update.
            for (int i = 0; i < 4; i++) {
                browser.get(i == 0 ? "/" : "/shop/product/" + List.of("red-shoes", "blue-hat", "green-sock").get(i - 1));
            }
            await(() -> !updates.isEmpty(), "first live update");
            browser.form("/login", "username=ada&password=lab");
            browser.authenticatedSession();
            int before = updates.size();
            await(() -> updates.size() > before, "update after the logged-in session");
            Thread.sleep(400);

            assertTrue(errors.isEmpty(), "live session errors: " + errors);
            Set<String> announced = new LinkedHashSet<>();
            List<String> duplicates = new ArrayList<>();
            System.out.println("\n  LIVE MODE over the lab:");
            for (LiveUpdate u : updates) {
                List<String> fresh = u.newSurfaces().stream().map(s -> s.skillId() + " " + label(u.result(), s))
                        .toList();
                System.out.printf("    update: %3d exchanges, %3d ms, new: %s%n", u.corpusSize(), u.millis(),
                        fresh.isEmpty() ? "-" : fresh);
                for (Surface s : u.newSurfaces()) {
                    if (!announced.add(s.id())) {
                        duplicates.add(s.skillId());
                    }
                }
            }
            assertTrue(duplicates.isEmpty(), "a surface was announced twice: " + duplicates);

            AnalysisResult last = updates.get(updates.size() - 1).result();
            Set<String> skills = new TreeSet<>();
            last.surfaces().forEach(s -> skills.add(s.skillId()));
            System.out.println("    skills mapped: " + skills);
            for (String expected : EXPECTED_FROM_BROWSING) {
                assertTrue(skills.contains(expected), "live mode missed " + expected + "; mapped " + skills);
            }
            assertEquals(corpus.size(), last.templates().stream().mapToInt(EndpointTemplate::hitCount).sum(),
                    "every accepted exchange must be in the last analysis");

            // Precision. Each of these fired before the skills were tightened, and each would put
            // a wrong item on a real checklist.
            assertNotMapped(last, "cors", "POST /login", "an Origin header on a form POST is not a CORS policy");
            assertNotMapped(last, "ssrf", "GET /download", "?path= names a file, not a URL");
            assertNotMapped(last, "ssrf", "POST /api/v2/profile/{id}/avatar", "a part named avatar is not a URL");
            assertNotMapped(last, "path-traversal", "POST /api/v2/users/{id}", "?name= is not a file path");
            assertNotMapped(last, "rest-api", "GET /shop/product/{slug}", "an HTML page is not an API");
            assertNotMapped(last, "idor-bola", "GET /shop/product/{slug}", "a product name is not an object id");
        }
    }

    // ------------------------------------------------------------------ feature 2: probe feedback

    @Test
    @DisplayName("safe probes confirm exactly what they prove, raise leads, and withhold secrets")
    void probesFeedTheChecklist() {
        LiveCorpus corpus = new LiveCorpus();
        browse().forEach(corpus::offer);
        AnalysisResult before = ENGINE.analyze(corpus.snapshot());

        SpideyAuditLog audit = new SpideyAuditLog();
        int labRequestsBefore = lab.seen().size();
        ProbeRunner.Result run = new ProbeRunner(new SocketTransport(), url -> url.startsWith(lab.origin()),
                audit, LOG).run(SafeProbeCatalog.plan(before.templates()), Mode.SAFE_ACTIVE,
                Cancellation.none(), m -> {
                });
        List<ProbeObservation> observations = run.observations();

        ProbeInterpreter.evidence(observations).forEach(corpus::offer);
        AnalysisResult after = ENGINE.analyze(corpus.snapshot());
        ProbeInterpreter.Interpretation interpretation = ProbeInterpreter.interpret(observations, after);

        System.out.println("\n  PROBES against the lab: " + run.sent() + " sent, " + run.refused() + " refused");
        interpretation.log().forEach(l -> System.out.println("    " + l));
        interpretation.leads().forEach(l -> System.out.println("    lead: " + l.title()));

        // Confirmations: each one a claim the probe's response actually demonstrated.
        Set<String> confirmed = new TreeSet<>();
        interpretation.verdicts().stream().filter(v -> v.status() == ItemStatus.CONFIRMED)
                .forEach(v -> confirmed.add(v.skillId() + "/" + v.testId()));
        System.out.println("    confirmed: " + confirmed);
        for (String expected : List.of("exposed-files/vcs-directory", "exposed-files/env-and-config",
                "exposed-files/api-documentation", "exposed-files/actuator-endpoints",
                "graphql/introspection", "cors/origin-reflection", "exposed-files/sourcemap-published")) {
            assertTrue(confirmed.contains(expected), "expected " + expected + " confirmed; got " + confirmed);
        }

        // Leads: facts no skill item covers.
        ChecklistItem unseen = lead(interpretation, "documented-but-unseen");
        List<String> ops = unseen.payloads().stream().map(Payload::value).toList();
        assertTrue(ops.contains("GET /api/v2/admin/users"), ops.toString());
        assertTrue(ops.contains("GET /api/v2/internal/export"), ops.toString());
        assertTrue(ops.contains("DELETE /api/v2/users/{userId}"), ops.toString());
        assertFalse(ops.contains("GET /api/v2/users/{userId}"),
                "an operation that was browsed is not undocumented-in-traffic: " + ops);
        assertTrue(lead(interpretation, "robots-disallowed").payloads().stream()
                .anyMatch(p -> p.value().equals("/backup/")));

        // The secret values in the lab's .env must never reach spidEy's corpus.
        assertTrue(corpus.snapshot().stream().noneMatch(e -> e.responseBody().contains("lab-not-a-real-secret")),
                "an environment file's values were kept");

        // And the probes themselves stayed read-only and away from anything destructive.
        List<SpideyLab.Seen> probeTraffic = lab.seen().subList(labRequestsBefore, lab.seen().size());
        for (SpideyLab.Seen s : probeTraffic) {
            boolean readOnly = Set.of("GET", "HEAD", "OPTIONS").contains(s.method());
            boolean introspection = s.method().equals("POST") && s.path().equals("/graphql")
                    && s.body().contains("__");
            assertTrue(readOnly || introspection, "probe sent " + s.method() + " " + s.path() + " " + s.body());
        }
        assertTrue(probeTraffic.stream().noneMatch(s -> s.path().contains("checkout") || s.path().contains("email")),
                "a probe reached a state-changing endpoint");
    }

    private static void assertNotMapped(AnalysisResult result, String skill, String endpoint, String why) {
        Map<String, EndpointTemplate> byKey = result.templatesByKey();
        boolean mapped = result.surfaces().stream().anyMatch(s -> s.skillId().equals(skill)
                && byKey.get(s.endpointKey()) != null && byKey.get(s.endpointKey()).label().equals(endpoint));
        assertFalse(mapped, "false positive: " + skill + " on " + endpoint + " - " + why);
    }

    private static ChecklistItem lead(ProbeInterpreter.Interpretation interpretation, String testId) {
        return interpretation.leads().stream().filter(l -> l.testId().equals(testId)).findFirst()
                .orElseThrow(() -> new AssertionError("missing lead " + testId + " in "
                        + interpretation.leads().stream().map(ChecklistItem::testId).toList()));
    }

    // ------------------------------------------------------------------ attack runner on the lab

    @Test
    @DisplayName("the attack runner, replaying the real session, finds the lab's simulated flaws")
    void attackRunnerAgainstTheLab() {
        List<HttpExchange> traffic = browse();
        AnalysisResult result = ENGINE.analyze(traffic);
        Map<String, HttpExchange> exemplars = Exemplars.byEndpoint(result.templates(), Exemplars.byId(traffic));
        AttackRunner runner = new AttackRunner(new SocketTransport(), url -> url.startsWith(lab.origin()),
                new SpideyAuditLog(), LOG);

        ChecklistItem traversal = item(result, "path-traversal", "basic-traversal", "/download");
        AttackRunner.Result t = run(runner, traversal, result, exemplars);
        System.out.println("\n  ATTACK RUNNER on the lab");
        System.out.println("    " + traversal.title() + ": " + t.sent() + " sent, " + t.interesting().size() + " differed");
        assertTrue(t.interesting().stream().anyMatch(r -> r.verdict().summary().contains("root:x:0:0")),
                "the simulated traversal must be flagged: " + t.note());

        ChecklistItem idor = item(result, "idor-bola", "horizontal-swap", "/api/v2/users/{id}");
        AttackRunner.Result i = run(runner, idor, result, exemplars);
        System.out.println("    " + idor.title() + ": " + i.sent() + " sent, " + i.interesting().size() + " differed");
        AttackRunner.Row neighbour = i.rows().stream()
                .filter(r -> r.request().path().startsWith("/api/v2/users/1002")).findFirst()
                .orElseThrow(() -> new AssertionError("id+1 was not tried"));
        assertEquals(200, neighbour.status(),
                "user 1002 answered 200 to user 1001's session - the session was carried and the swap worked");
    }

    private static ChecklistItem item(AnalysisResult result, String skill, String test, String pathFragment) {
        Map<String, EndpointTemplate> byKey = result.templatesByKey();
        return result.checklist().stream()
                .filter(c -> c.skillId().equals(skill) && c.testId().equals(test))
                .filter(c -> byKey.get(c.endpointKey()).templatePath().contains(pathFragment))
                .findFirst().orElseThrow(() -> new AssertionError("no " + skill + "/" + test + " on " + pathFragment));
    }

    private static AttackRunner.Result run(AttackRunner runner, ChecklistItem item, AnalysisResult result,
                                           Map<String, HttpExchange> exemplars) {
        AttackPlanner.Plan plan = AttackPlanner.plan(item, result.templatesByKey().get(item.endpointKey()),
                exemplars.get(item.endpointKey()));
        return runner.run(plan, Mode.ATTACK, Cancellation.none(), m -> {
        });
    }

    // ------------------------------------------------------------------ local model over the lab

    @Test
    @DisplayName("the local-model pass over lab traffic keeps only grounded findings")
    void aiPassOverTheLab() {
        OllamaClient ollama = new OllamaClient(new LocalHttp(), OllamaClient.DEFAULT_BASE_URL);
        Assumptions.assumeTrue(ollama.isReachable(), "Ollama is not running");
        List<LlmModel> models = ollama.models();
        LlmModel model = models.stream().filter(m -> m.id().startsWith("qwen3:30b")).findFirst()
                .orElse(models.get(0));

        List<HttpExchange> traffic = browse();
        AnalysisResult result = ENGINE.analyze(traffic);
        AiAnalyzer.Outcome outcome = new AiAnalyzer(ollama,
                new SurfacePacker(new Redactor(new DefaultRegexEngine(LOG))))
                .analyze(result, result.templates().stream().filter(t -> !t.isStatic()).toList(),
                        Exemplars.byEndpoint(result.templates(), Exemplars.byId(traffic)),
                        SkillLoader.loadBuiltIns().skills(), model, () -> false, p -> {
                        });

        System.out.printf("%n  AI PASS over the lab with %s: %d batches, %.1f s, %d kept, %d rejected%n",
                model.id(), outcome.batchesRun(), outcome.millis() / 1000.0,
                outcome.items().size(), outcome.rejected().size());
        outcome.items().forEach(i -> System.out.println("    + [" + i.skillId() + "] " + i.title()));
        outcome.rejected().forEach(r -> System.out.println("    - " + r.title() + " :: " + r.reason()));

        assertTrue(outcome.batchesRun() > 0);
        assertTrue(outcome.items().stream().allMatch(i -> i.origin() == Origin.LLM));
    }

    private static String label(AnalysisResult result, Surface surface) {
        EndpointTemplate t = result.templatesByKey().get(surface.endpointKey());
        return t == null ? "?" : t.label();
    }
}
