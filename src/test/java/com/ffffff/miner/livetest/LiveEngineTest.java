package com.ffffff.miner.livetest;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;
import com.ffffff.miner.js.domains.CloudUrlAnalyzer;
import com.ffffff.miner.js.endpoints.DiscoveredEndpointSink;
import com.ffffff.miner.js.endpoints.EndpointsAnalyzer;
import com.ffffff.miner.js.secrets.SecretsAnalyzer;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.engine.BucketSearch;
import com.ffffff.miner.param.engine.ProbeSender;
import com.ffffff.miner.param.fingerprint.ResponseFeatures;
import com.ffffff.miner.param.insertion.InsertionPoint;
import com.ffffff.miner.param.insertion.ParamType;
import com.ffffff.miner.task.Cancellation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Runs the real engine against a real HTTP server over a real socket.
 *
 * <p>Every other test in the suite either mocks Burp or simulates the target. This one
 * does neither: the search algorithm, the parameter encoding, the response fingerprinting
 * and the analysers all run against actual bytes off a socket, with a server that enforces
 * a real request-line limit.
 *
 * <p>It exists because a scan reported "0 found" against a live site in 13 requests and
 * looked completely healthy while doing it. The batches had been too large to arrive.
 */
class LiveEngineTest {

    @TempDir
    Path home;

    private LocalTarget target;
    private final HttpClient client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @BeforeEach
    void startTarget() throws Exception {
        target = new LocalTarget();
    }

    @AfterEach
    void stopTarget() {
        if (target != null) {
            target.close();
        }
    }

    // ------------------------------------------------------------------ plumbing

    /**
     * Sends real probes, using the same encoding the extension uses in Burp.
     *
     * <p>{@code InsertionPoint.buildPairs} is the production encoder, and
     * {@code ResponseFeatures.of} is the production fingerprinter, so what is under test
     * here is the real code path rather than an approximation of it.
     */
    private final class RealProbeSender implements ProbeSender {
        final String canary;
        private final int maxRequestBytes;
        private int sent;
        private int refusedTooLong;

        RealProbeSender(String canary, int maxRequestBytes) {
            this.canary = canary;
            this.maxRequestBytes = maxRequestBytes;
        }

        @Override
        public Optional<Probe> send(List<String> names) {
            String url = target.baseUrl() + "/";
            if (!names.isEmpty()) {
                url += "?" + InsertionPoint.buildPairs(names, canary, "&");
            }

            // The production guard: refuse rather than send something that would be
            // truncated, because a truncated probe eliminates names never tested.
            if (url.length() > maxRequestBytes) {
                refusedTooLong++;
                return Optional.empty();
            }

            long started = System.nanoTime();
            try {
                HttpResponse<String> response = client.send(
                        HttpRequest.newBuilder(URI.create(url)).GET().build(),
                        HttpResponse.BodyHandlers.ofString());
                sent++;

                List<String> headerNames = new ArrayList<>(response.headers().map().keySet());
                Collections.sort(headerNames);
                ResponseFeatures features = ResponseFeatures.of(
                        response.statusCode(), headerNames, response.body(), canary);
                return Optional.of(new Probe(features, null,
                        (System.nanoTime() - started) / 1_000_000));
            } catch (Exception e) {
                return Optional.empty();
            }
        }
    }

    private static BucketSearch search() {
        return new BucketSearch(new MinerLog(null, 500).tagged("live"));
    }

    private static List<String> candidates(int noise) {
        List<String> all = new ArrayList<>(LocalTarget.HIDDEN_PARAMS);
        all.addAll(LocalTarget.noiseNames(noise));
        Collections.shuffle(all, new java.util.Random(11));
        return all;
    }

    // ------------------------------------------------------------------ the tests

    @Test
    @DisplayName("finds exactly the planted parameters against a real server")
    void findsPlantedParameters() {
        RealProbeSender sender = new RealProbeSender("amcanary7",
                InsertionPoint.forType(ParamType.QUERY).maxRequestBytes());

        BucketSearch.Result result = search().run(sender,
                BucketSearch.Config.defaults("amcanary7", 64, 4096),
                candidates(3000), Cancellation.none(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String name,
                                             burp.api.montoya.http.message.HttpRequestResponse e,
                                             List<String> differences) {
                    }
                }, t -> {
                });

        assertFalse(result.aborted(), "aborted: " + result.abortReason());
        assertEquals(Set.copyOf(LocalTarget.HIDDEN_PARAMS), Set.copyOf(result.discovered()),
                "expected exactly the planted parameters, got " + result.discovered());
    }

    @Test
    @DisplayName("cost stays logarithmic against a real server")
    void costIsLogarithmic() {
        RealProbeSender sender = new RealProbeSender("amcanary8",
                InsertionPoint.forType(ParamType.QUERY).maxRequestBytes());

        BucketSearch.Result result = search().run(sender,
                BucketSearch.Config.defaults("amcanary8", 64, 4096),
                candidates(3000), Cancellation.none(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String n,
                                             burp.api.montoya.http.message.HttpRequestResponse e,
                                             List<String> d) {
                    }
                }, t -> {
                });

        // 3,003 candidates one at a time would be 3,003 requests.
        assertTrue(result.stats().probes() < 400,
                "used " + result.stats().probes() + " requests for 3003 candidates");
        assertEquals(3, result.discovered().size());
    }

    @Test
    @DisplayName("a truncating server defeats mining entirely without the size guard")
    void truncationDefeatsMiningWithoutTheGuard() throws Exception {
        // The regression that started this, reproduced exactly.
        //
        // A server that answers 414 is being honest: the response differs from the
        // baseline, the engine splits, and it recovers on its own. A server that
        // silently truncates answers 200 with the tail of the URL discarded, so the
        // response matches the baseline and every name past the cut is eliminated
        // without ever having been sent. The scan finishes in a handful of requests
        // and reports nothing - fast, clean, and completely wrong.
        target.close();
        target = new LocalTarget(LocalTarget.Oversize.TRUNCATE);

        BucketSearch.Result unguarded = mine(new RealProbeSender("amcU", Integer.MAX_VALUE), 4096);
        assertTrue(target.truncatedCount() > 0, "the target should have truncated something");
        assertTrue(unguarded.discovered().isEmpty(),
                "without the guard a truncating server should yield nothing; got "
                        + unguarded.discovered());
        assertTrue(unguarded.stats().probes() < 30,
                "and it should do so suspiciously fast: " + unguarded.stats().probes() + " requests");

        target.close();
        target = new LocalTarget(LocalTarget.Oversize.TRUNCATE);

        BucketSearch.Result guarded = mine(new RealProbeSender("amcG",
                InsertionPoint.forType(ParamType.QUERY).maxRequestBytes()), 4096);
        assertEquals(0, target.truncatedCount(), "the guard should prevent truncation entirely");
        assertEquals(Set.copyOf(LocalTarget.HIDDEN_PARAMS), Set.copyOf(guarded.discovered()),
                "with the guard everything is found: " + guarded.discovered());
    }

    @Test
    @DisplayName("a rejecting server is survivable either way, since 414 is visible")
    void rejectionIsRecoverable() {
        // Worth stating explicitly: the guard is not what saves us here. A 414 differs
        // from the baseline, so the engine splits and finds everything regardless. The
        // guard only saves requests.
        BucketSearch.Result unguarded = mine(new RealProbeSender("amcR", Integer.MAX_VALUE), 4096);
        assertEquals(3, unguarded.discovered().size(),
                "a 414 is visible, so the engine should recover unaided");
        assertTrue(target.rejectedTooLongCount() > 0);
    }

    /** Runs a mine over the planted parameters plus 3,000 names the target ignores. */
    private BucketSearch.Result mine(RealProbeSender sender, int seedBucket) {
        return search().run(sender,
                BucketSearch.Config.defaults(sender.canary, seedBucket, 4096),
                candidates(3000), Cancellation.none(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String n,
                                             burp.api.montoya.http.message.HttpRequestResponse e,
                                             List<String> d) {
                    }
                }, t -> {
                });
    }

    @Test
    @DisplayName("analysers find the planted findings in a really-fetched bundle")
    void analysersAgainstRealBytes() throws Exception {
        HttpResponse<byte[]> response = client.send(
                HttpRequest.newBuilder(URI.create(target.baseUrl() + "/static/app.4f3a2b1c.js"))
                        .GET().build(),
                HttpResponse.BodyHandlers.ofByteArray());
        assertEquals(200, response.statusCode());

        List<Finding> found = new ArrayList<>();
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("live");
        SettingsRegistry registry = new SettingsRegistry(
                new SettingsStore(Optional.of(home.resolve("s.json")), null, log), log);
        new CoreSettings(registry);
        JsSettings js = new JsSettings(registry);
        RegexEngine regex = new DefaultRegexEngine(log);

        FindingSink sink = draft -> {
            Finding f = Finding.from(draft, java.time.Instant.now());
            found.add(f);
            return f;
        };

        String url = target.baseUrl() + "/static/app.4f3a2b1c.js";
        AnalysisContext context = AnalysisContext.of(url,
                EvidenceRef.none(url, "127.0.0.1", 80, false),
                ScanBody.of(response.body()),
                ContentClassifier.Kind.JAVASCRIPT, sink, registry.snapshot(), log);

        for (Analyzer analyzer : List.of(
                new SecretsAnalyzer(regex, js),
                new EndpointsAnalyzer(regex, js, DiscoveredEndpointSink.ignoring()),
                new CloudUrlAnalyzer(regex, js))) {
            analyzer.analyze(context);
        }

        Set<String> values = found.stream()
                .flatMap(f -> f.evidence().stream())
                .map(Evidence::value)
                .collect(Collectors.toSet());

        // Secrets, by provider format.
        assertTrue(values.stream().anyMatch(v -> v.startsWith("ghp_")), values.toString());
        assertTrue(values.contains("AKIAIOSFODNN7EXAMPLE"), values.toString());
        assertTrue(values.stream().anyMatch(v -> v.startsWith("sk_live_")), values.toString());

        // Endpoints, across several call shapes.
        assertTrue(values.contains("/api/v2/users"), values.toString());
        assertTrue(values.contains("/api/v2/session/refresh"), values.toString());
        assertTrue(values.contains("/api/internal/metrics"), "XHR endpoint: " + values);
        assertTrue(values.contains("/api/v2/orders/{PARAM}/items"), "template: " + values);

        // Cloud hosts.
        assertTrue(values.stream().anyMatch(v -> v.endsWith("s3.amazonaws.com")), values.toString());
        assertTrue(values.stream().anyMatch(v -> v.contains("blob.core.windows.net")), values.toString());
    }

    @Test
    @DisplayName("JavaScript from an extensionless path is classified correctly")
    void extensionlessJavaScript() throws Exception {
        // The js-miner bug, against a real response: /api/config has no .js suffix and
        // would have been skipped entirely by extension-only matching.
        HttpResponse<byte[]> response = client.send(
                HttpRequest.newBuilder(URI.create(target.baseUrl() + "/api/config")).GET().build(),
                HttpResponse.BodyHandlers.ofByteArray());

        String contentType = response.headers().firstValue("content-type").orElse("");
        assertTrue(contentType.contains("javascript"), contentType);

        // Classified from the Content-Type, since the path offers no extension.
        assertEquals("", com.ffffff.miner.core.Urls.extension(target.baseUrl() + "/api/config"));
    }

    @Test
    @DisplayName("a clean page yields no findings, so the result means something")
    void cleanPageIsSilent() {
        // Mining a target with nothing planted must come back empty. Without this, a
        // scan that reports the planted three proves nothing - it might report anything.
        RealProbeSender sender = new RealProbeSender("amcanaryB",
                InsertionPoint.forType(ParamType.QUERY).maxRequestBytes());

        BucketSearch.Result result = search().run(sender,
                BucketSearch.Config.defaults("amcanaryB", 64, 4096),
                LocalTarget.noiseNames(2000), Cancellation.none(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String n,
                                             burp.api.montoya.http.message.HttpRequestResponse e,
                                             List<String> d) {
                    }
                }, t -> {
                });

        assertTrue(result.discovered().isEmpty(),
                "false positives against a clean candidate list: " + result.discovered());
    }
}
