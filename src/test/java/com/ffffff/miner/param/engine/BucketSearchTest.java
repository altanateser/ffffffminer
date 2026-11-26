package com.ffffff.miner.param.engine;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BucketSearchTest {

    private static final BucketSearch.Observer SILENT = new BucketSearch.Observer() {
        @Override
        public void onDiscovered(String name,
                                 burp.api.montoya.http.message.HttpRequestResponse evidence,
                                 List<String> differences) {
        }
    };

    private BucketSearch search() {
        return new BucketSearch(new MinerLog(null, 500).tagged("test"));
    }

    private static List<String> wordlist(int size, String... planted) {
        List<String> words = new ArrayList<>(size);
        for (String plant : planted) {
            words.add(plant);
        }
        for (int i = words.size(); i < size; i++) {
            words.add("candidate" + i);
        }
        java.util.Collections.shuffle(words, new java.util.Random(7));
        return words;
    }

    private BucketSearch.Result run(FakeTarget target, List<String> candidates) {
        return search().run(target,
                BucketSearch.Config.defaults("zq7x", 64, 4096),
                candidates, Cancellation.none(), SILENT, tested -> {
                });
    }

    @Test
    @DisplayName("finds a hidden parameter among thousands of candidates")
    void findsHiddenParameter() {
        FakeTarget target = new FakeTarget(1).withLiveParameters("debug");
        BucketSearch.Result result = run(target, wordlist(4096, "debug"));

        assertEquals(List.of("debug"), result.discovered());
        assertFalse(result.aborted());
    }

    @Test
    @DisplayName("cost is logarithmic, not linear - the whole point of the technique")
    void costIsLogarithmic() {
        int candidates = 8192;
        FakeTarget target = new FakeTarget(2).withLiveParameters("debug", "admin");
        BucketSearch.Result result = run(target, wordlist(candidates, "debug", "admin"));

        assertTrue(result.discovered().containsAll(List.of("debug", "admin")),
                result.discovered().toString());

        // Testing one name per request would be 8192 requests. Bucketing should need
        // roughly candidates/bucketSize eliminations plus a handful of splits per find.
        // A generous ceiling still fails loudly if bucketing silently stops working.
        assertTrue(result.stats().probes() < candidates / 4,
                "used " + result.stats().probes() + " requests for " + candidates
                        + " candidates - bucketing is not working");
    }

    @Test
    @DisplayName("finds several parameters in one run")
    void findsMultipleParameters() {
        FakeTarget target = new FakeTarget(3)
                .withLiveParameters("debug", "admin", "internal", "trace");
        BucketSearch.Result result = run(target,
                wordlist(2048, "debug", "admin", "internal", "trace"));

        assertTrue(result.discovered().containsAll(
                List.of("debug", "admin", "internal", "trace")), result.discovered().toString());
    }

    @Test
    @DisplayName("a page with a rotating token does not produce false discoveries")
    void survivesNoisyPage() {
        // The failure mode that matters: an unstable feature makes every bucket look
        // different, and a naive miner reports the entire wordlist.
        FakeTarget target = new FakeTarget(4).noisy().withLiveParameters("debug");
        BucketSearch.Result result = run(target, wordlist(1024, "debug"));

        assertTrue(result.discovered().size() <= 2,
                "noise produced " + result.discovered().size() + " findings: "
                        + result.discovered());
        assertFalse(result.discovered().contains("candidate5"), result.discovered().toString());
    }

    @Test
    @DisplayName("a WAF that reacts to any unknown parameter yields nothing, not everything")
    void survivesWaf() {
        // Every probe looks different, but an invented name looks different too - so
        // nothing is attributable to a real parameter.
        FakeTarget target = new FakeTarget(5)
                .withWafRejectingUnknownParams()
                .withLiveParameters("debug");
        BucketSearch.Result result = run(target, wordlist(512, "debug"));

        assertTrue(result.discovered().isEmpty() || result.aborted(),
                "a WAF must not yield a wordlist dump; got " + result.discovered().size()
                        + " findings");
    }

    @Test
    @DisplayName("finds nothing when there is nothing to find")
    void cleanTargetYieldsNothing() {
        BucketSearch.Result result = run(new FakeTarget(6), wordlist(2048));
        assertTrue(result.discovered().isEmpty(), result.discovered().toString());
    }

    @Test
    @DisplayName("adapts when the server rejects oversized requests")
    void adaptsToRequestSizeLimit() {
        // The server refuses anything over 20 names, so the initial bucket of 64 fails
        // and the sizer must back off rather than the run collapsing.
        FakeTarget target = new FakeTarget(7)
                .withRequestLimit(20)
                .withLiveParameters("debug");
        BucketSearch.Result result = run(target, wordlist(512, "debug"));

        assertTrue(result.discovered().contains("debug"),
                "should still find the parameter after backing off: " + result.discovered());
    }

    @Test
    @DisplayName("intermittent failures do not abort the run")
    void survivesFlakyTarget() {
        FakeTarget target = new FakeTarget(8).withFailureRate(0.15).withLiveParameters("debug");
        BucketSearch.Result result = run(target, wordlist(512, "debug"));
        assertFalse(result.aborted(), result.abortReason());
    }

    @Test
    @DisplayName("an unreachable target aborts with a reason instead of reporting nothing found")
    void unreachableTargetAborts() {
        // "Found nothing" and "could not connect" must not look the same to the user.
        FakeTarget target = new FakeTarget(9).withFailureRate(1.0);
        BucketSearch.Result result = run(target, wordlist(128, "debug"));

        assertTrue(result.aborted());
        assertTrue(result.abortReason().contains("baseline"), result.abortReason());
    }

    @Test
    @DisplayName("cancellation stops the search promptly")
    void cancellationStops() {
        FakeTarget target = new FakeTarget(10).withLiveParameters("debug");
        Cancellation cancellation = new Cancellation();

        // Cancel as soon as any progress is reported. Cancellation unwinds by throwing,
        // which TaskManager catches and records as CANCELLED - here we just need to know
        // the search stopped rather than running to completion.
        try {
            search().run(target, BucketSearch.Config.defaults("zq7x", 64, 4096),
                    wordlist(65536, "debug"), cancellation, SILENT,
                    tested -> cancellation.cancel());
        } catch (Cancellation.CancelledException expected) {
            // This is the normal exit path for a cancelled run.
        }

        assertTrue(target.requestCount() < 200,
                "kept going after cancellation: " + target.requestCount() + " requests");
    }

    @Test
    @DisplayName("the discovered callback carries the evidence of what changed")
    void observerReceivesDifferences() {
        FakeTarget target = new FakeTarget(11).withLiveParameters("debug");
        List<String> captured = new ArrayList<>();

        search().run(target, BucketSearch.Config.defaults("zq7x", 64, 1024),
                wordlist(256, "debug"), Cancellation.none(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String name,
                                             burp.api.montoya.http.message.HttpRequestResponse evidence,
                                             List<String> differences) {
                        captured.addAll(differences);
                    }
                }, tested -> {
                });

        assertFalse(captured.isEmpty(), "a finding must say which features changed");
        assertTrue(captured.stream().anyMatch(d -> d.startsWith("BODY_LENGTH")), captured.toString());
    }

    @Test
    @DisplayName("an empty candidate list costs nothing")
    void emptyCandidates() {
        BucketSearch.Result result = run(new FakeTarget(12), List.of());
        assertEquals(0, result.stats().probes());
        assertTrue(result.discovered().isEmpty());
    }

    @Test
    @DisplayName("a forced bucket size is respected")
    void forcedBucketSize() {
        FakeTarget target = new FakeTarget(13).withLiveParameters("debug");
        BucketSearch.Result result = search().run(target,
                new BucketSearch.Config("zq7x", 4, 64, 4096, 32, 6, 100),
                wordlist(512, "debug"), Cancellation.none(), SILENT, t -> {
                });
        assertTrue(result.discovered().contains("debug"), result.discovered().toString());
    }

    @Test
    @DisplayName("decoy generation produces a different but similar name")
    void decoyGeneration() {
        assertFalse(BucketSearch.decoyLike("debug", "zq7x").equals("debug"));
        assertEquals("debug".length(), BucketSearch.decoyLike("debug", "zq7x").length());
        // Separators are preserved so the decoy stays a legal name in the same shape.
        assertTrue(BucketSearch.decoyLike("x-real-ip", "zq7x").matches("[a-z]-[a-z]{4}-[a-z]{2}"));
    }
}
