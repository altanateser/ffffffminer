package com.ffffff.spidey.live;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class LiveSessionTest {

    private static final RuleEngine ENGINE = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));

    private final List<LiveUpdate> updates = new CopyOnWriteArrayList<>();
    private final List<Throwable> errors = new CopyOnWriteArrayList<>();
    private final AtomicReference<LiveCorpus> corpus = new AtomicReference<>(new LiveCorpus());
    private LiveSession session;

    private LiveSession start(Duration quiet, Duration maxDelay) {
        session = new LiveSession(corpus::get, ENGINE::analyze, HttpExchange::inScope,
                updates::add, errors::add, AnalysisResult.empty(), quiet, maxDelay);
        session.start();
        return session;
    }

    @AfterEach
    void stop() {
        if (session != null) {
            session.close();
        }
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 5000;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("timed out waiting for: " + what);
            }
            Thread.sleep(20);
        }
    }

    private static HttpExchange upload(int id) {
        return Fixtures.post("/api/v2/profile/" + id + "/avatar").authenticated()
                .multipart("--X\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\n\nX\n--X--")
                .build();
    }

    @Test
    @DisplayName("a burst of traffic becomes one update, not one per request")
    void burstIsCoalesced() throws Exception {
        start(Duration.ofMillis(300), Duration.ofSeconds(10));
        for (int i = 0; i < 25; i++) {
            session.offer(Fixtures.get("/api/orders/" + i).authenticated().build());
        }
        await(() -> !updates.isEmpty(), "first update");
        Thread.sleep(700);

        assertEquals(1, updates.size(), "25 requests in one burst must produce a single re-analysis");
        assertEquals(25, updates.get(0).corpusSize());
    }

    @Test
    @DisplayName("continuous traffic still updates, at the max-delay cadence")
    void continuousTrafficStillUpdates() throws Exception {
        start(Duration.ofMillis(400), Duration.ofMillis(600));
        long until = System.currentTimeMillis() + 1800;
        int i = 0;
        // A request every 100 ms never leaves 400 ms of quiet; only max-delay can fire.
        while (System.currentTimeMillis() < until) {
            session.offer(Fixtures.get("/api/orders/" + i++).build());
            Thread.sleep(100);
        }
        assertTrue(updates.size() >= 2,
                "a tester who never stops browsing must still see updates, got " + updates.size());
    }

    @Test
    @DisplayName("a new surface is reported once, the moment it first appears")
    void newSurfacesReportedOnce() throws Exception {
        start(Duration.ofMillis(150), Duration.ofSeconds(5));

        session.offer(Fixtures.get("/about").build());
        await(() -> updates.size() == 1, "baseline update");
        assertTrue(updates.get(0).newSurfaces().stream().noneMatch(s -> s.skillId().equals("file-upload")));

        session.offer(upload(1));
        await(() -> updates.size() == 2, "update after the upload");
        List<String> first = updates.get(1).newSurfaces().stream().map(Surface::skillId).toList();
        assertTrue(first.contains("file-upload"), "the first upload endpoint must be announced: " + first);

        session.offer(upload(2));
        await(() -> updates.size() == 3, "update after a second upload to the same endpoint");
        assertFalse(updates.get(2).newSurfaces().stream().anyMatch(s -> s.skillId().equals("file-upload")),
                "the same endpoint seen again is not news");
    }

    @Test
    @DisplayName("out-of-scope traffic is ignored, not analysed")
    void filterApplies() throws Exception {
        start(Duration.ofMillis(100), Duration.ofSeconds(5));
        HttpExchange outOfScope = new HttpExchange("x1", null, null, false, "GET", "other.example", 443, true,
                "/a", "", null, "", "", 200, null, "", "", 0, 0, null);

        assertFalse(session.offer(outOfScope));
        assertEquals(1, session.ignored());
        assertEquals(0, corpus.get().size());
    }

    @Test
    @DisplayName("a burst of ignored traffic is reported with its final total, off the proxy thread")
    void ignoredTrafficIsReported() throws Exception {
        List<Long> reports = new CopyOnWriteArrayList<>();
        List<String> threads = new CopyOnWriteArrayList<>();
        start(Duration.ofMillis(100), Duration.ofSeconds(5)).onIgnored(count -> {
            reports.add(count);
            threads.add(Thread.currentThread().getName());
        });
        for (int i = 0; i < 25; i++) {
            session.offer(new HttpExchange("x" + i, null, null, false, "GET", "127.0.0.1", 8088, false,
                    "/p" + i, "", null, "", "", 200, null, "", "", 0, 0, null));
        }

        await(() -> !reports.isEmpty() && reports.getLast() == 25, "the final total to be reported");
        assertTrue(threads.stream().allMatch("spidey-live"::equals), "reported from the worker: " + threads);
        Thread.sleep(500);
        assertEquals(25L, reports.getLast(), "no further reports once the count stops changing");
        assertTrue(reports.size() <= 3, "coalesced per tick, not one per request: " + reports);
    }

    @Test
    @DisplayName("offer never throws on the proxy thread, and a failing analysis does not kill the loop")
    void resilient() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean failNext = new java.util.concurrent.atomic.AtomicBoolean(true);
        session = new LiveSession(corpus::get,
                exchanges -> {
                    if (failNext.getAndSet(false)) {
                        throw new IllegalStateException("simulated analysis failure");
                    }
                    return ENGINE.analyze(exchanges);
                },
                e -> {
                    throw new IllegalArgumentException("filter blew up");
                },
                updates::add, errors::add, AnalysisResult.empty(), Duration.ofMillis(50), Duration.ofSeconds(5));
        session.start();

        assertFalse(session.offer(Fixtures.get("/a").build()), "a broken filter must not throw into the proxy");
        assertEquals(1, errors.size());

        session.close();
        session = new LiveSession(corpus::get,
                exchanges -> {
                    if (failNext.getAndSet(false)) {
                        throw new IllegalStateException("simulated analysis failure");
                    }
                    return ENGINE.analyze(exchanges);
                },
                e -> true, updates::add, errors::add, AnalysisResult.empty(),
                Duration.ofMillis(50), Duration.ofSeconds(5));
        failNext.set(true);
        session.start();
        session.offer(Fixtures.get("/a").build());
        await(() -> errors.size() == 2, "the simulated failure to be reported");
        session.offer(Fixtures.get("/b").build());
        await(() -> !updates.isEmpty(), "the loop to survive and produce an update");
    }

    @Test
    @DisplayName("the corpus deduplicates, caps, and says how much it refused")
    void corpusBounds() {
        LiveCorpus small = new LiveCorpus(3);
        HttpExchange a = Fixtures.get("/a").build();

        assertTrue(small.offer(a));
        assertFalse(small.offer(a), "the same exchange twice is one exchange");
        small.offer(Fixtures.get("/b").build());
        small.offer(Fixtures.get("/c").build());
        assertFalse(small.offer(Fixtures.get("/d").build()));

        assertEquals(3, small.size());
        assertEquals(1, small.refused(), "refusals are counted so the UI can say so");
    }
}
