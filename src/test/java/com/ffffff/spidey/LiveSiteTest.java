package com.ffffff.spidey;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Source;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbePolicy;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.probe.SafeProbeCatalog;
import com.ffffff.spidey.report.MarkdownReport;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

/**
 * Runs the whole pipeline over traffic fetched from a real site.
 *
 * <p>Gated behind {@code -Dspidey.liveSite=<origin>} and off by default, because a test that
 * reaches out to somebody's server on every {@code ./build.sh test} is a test that eventually
 * does so from a machine, or against a host, nobody intended. The target must be one the
 * runner is authorised to test.
 *
 * <p>What this validates that a fixture cannot: real server responses, real header sets, real
 * minified JavaScript, and a real CDN sitting in front of it all. Synthetic traffic is written
 * by the same person who wrote the detectors and so tends to agree with them.
 */
@EnabledIfSystemProperty(named = "spidey.liveSite", matches = ".+")
class LiveSiteTest {

    /** Sequential, with a pause between requests. This is somebody's live server. */
    private static final Duration POLITE_DELAY = Duration.ofMillis(300);

    private static final int MAX_PAGES = 24;

    private static String origin() {
        String value = System.getProperty("spidey.liveSite");
        return value.endsWith("/") ? value.substring(0, value.length() - 1) : value;
    }

    @Test
    @DisplayName("the full pipeline runs over live traffic and produces a coherent checklist")
    void liveRun() throws Exception {
        String origin = origin();
        System.out.println("\n  === spidEy live run against " + origin + " ===\n");

        List<HttpExchange> corpus = crawl(origin);
        System.out.println("  fetched " + corpus.size() + " responses\n");

        RuleEngine engine = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 500).tagged("live")));
        AnalysisResult result = engine.analyze(corpus);

        printEndpoints(result);
        printSurfaces(result);
        printChecklist(result);
        printProbePlan(result);
        printHeaderPosture(corpus);

        runAiPassIfAvailable(result, corpus);

        String report = MarkdownReport.render(result, Instant.now(), origin);
        // Forwarded properties arrive as "" when unset, and Path.of("") is the current
        // directory, not a file.
        String configured = System.getProperty("spidey.reportOut", "");
        java.nio.file.Path out = java.nio.file.Path.of(
                configured.isBlank() ? "build/spidey-live-report.md" : configured);
        java.nio.file.Files.createDirectories(out.toAbsolutePath().getParent());
        java.nio.file.Files.writeString(out, report);
        System.out.println("  report written to " + out.toAbsolutePath() + "\n");

        org.junit.jupiter.api.Assertions.assertFalse(corpus.isEmpty(), "nothing was fetched");
        org.junit.jupiter.api.Assertions.assertFalse(result.templates().isEmpty(),
                "the normalizer produced no endpoints from real traffic");
    }

    /**
     * Runs the local model over the same live corpus, when a backend is up.
     *
     * <p>The last thing a fixture cannot validate: whether evidence grounding holds when the
     * evidence is real minified JavaScript and a real CDN's headers rather than text written
     * by the same person who wrote the validator.
     */
    private static void runAiPassIfAvailable(AnalysisResult result, List<HttpExchange> corpus) {
        var http = new com.ffffff.spidey.llm.LocalHttp();
        var ollama = new com.ffffff.spidey.llm.OllamaClient(
                http, com.ffffff.spidey.llm.OllamaClient.DEFAULT_BASE_URL);
        if (!ollama.isReachable()) {
            System.out.println("  AI PASS: skipped, no local backend reachable\n");
            return;
        }
        var models = ollama.models();
        var model = models.stream().filter(m -> m.id().startsWith("qwen3:30b")).findFirst()
                .or(() -> models.stream().filter(m -> !m.thinking()).findFirst())
                .orElse(models.get(0));

        var regex = new DefaultRegexEngine(new MinerLog(null, 500).tagged("live"));
        var analyzer = new com.ffffff.spidey.llm.AiAnalyzer(ollama,
                new com.ffffff.spidey.llm.SurfacePacker(
                        new com.ffffff.spidey.llm.Redactor(regex)));

        Map<String, HttpExchange> exemplars = com.ffffff.spidey.rules.Exemplars.byEndpoint(
                result.templates(), com.ffffff.spidey.rules.Exemplars.byId(corpus));

        System.out.println("  AI PASS with " + model.id() + " over live traffic");
        var outcome = analyzer.analyze(result,
                result.templates().stream().filter(t -> !t.isStatic()).toList(),
                exemplars, SkillLoader.loadBuiltIns().skills(), model, () -> false,
                p -> System.out.println("    batch " + p.batch() + "/" + p.totalBatches()
                        + "  " + p.phase()));

        System.out.printf("    %d kept, %d rejected, %.0f s, %d prompt tok%n",
                outcome.items().size(), outcome.rejected().size(),
                outcome.millis() / 1000.0, outcome.promptTokens());
        for (ChecklistItem item : outcome.items()) {
            System.out.println("    + [" + item.skillId() + "] " + item.title());
        }
        for (var rejection : outcome.rejected()) {
            System.out.println("    - " + rejection.title() + " :: " + rejection.reason());
        }
        System.out.println();
    }

    // ------------------------------------------------------------------ crawl

    /**
     * Fetches the homepage, then same-origin links and referenced assets found on it.
     *
     * <p>One level deep and capped. The point is to give the detection engine a realistic
     * corpus, not to enumerate the site.
     */
    private static List<HttpExchange> crawl(String origin) throws Exception {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NORMAL)
                .build();

        List<String> queue = new ArrayList<>();
        queue.add(origin + "/");
        List<HttpExchange> corpus = new ArrayList<>();
        java.util.Set<String> seen = new java.util.LinkedHashSet<>();

        for (int i = 0; i < queue.size() && corpus.size() < MAX_PAGES; i++) {
            String url = queue.get(i);
            if (!seen.add(url)) {
                continue;
            }
            HttpExchange exchange = fetch(client, url);
            if (exchange == null) {
                continue;
            }
            corpus.add(exchange);
            System.out.printf("    %3d  %-58s %s%n", exchange.status(),
                    shorten(url, 58), exchange.responseContentType());

            if (i == 0) {
                for (String found : discover(origin, exchange.responseBody())) {
                    if (!queue.contains(found)) {
                        queue.add(found);
                    }
                }
            }
            Thread.sleep(POLITE_DELAY.toMillis());
        }
        return corpus;
    }

    /** Same-origin links and assets referenced by a page. */
    private static List<String> discover(String origin, String body) {
        java.util.LinkedHashSet<String> out = new java.util.LinkedHashSet<>();
        for (String attribute : List.of("href", "src")) {
            int from = 0;
            while (true) {
                int at = body.indexOf(attribute + "=\"", from);
                if (at < 0) {
                    break;
                }
                int start = at + attribute.length() + 2;
                int end = body.indexOf('"', start);
                if (end < 0) {
                    break;
                }
                String value = body.substring(start, end);
                from = end;
                int hash = value.indexOf('#');
                if (hash >= 0) {
                    value = value.substring(0, hash);
                }
                if (value.isEmpty()) {
                    continue;
                }
                if (value.startsWith("/") && !value.startsWith("//")) {
                    out.add(origin + value);
                } else if (value.startsWith(origin)) {
                    out.add(value);
                }
            }
        }
        // Two well-known paths any tester would look at, and nothing else unsolicited.
        out.add(origin + "/robots.txt");
        out.add(origin + "/sitemap.xml");
        return new ArrayList<>(out);
    }

    /** One request, projected into the same shape the Burp adapter produces. */
    private static HttpExchange fetch(HttpClient client, String url) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(20))
                    .header("User-Agent", "spidEy-validation/0.2 (authorised owner test)")
                    .header("Accept", "*/*")
                    .GET()
                    .build();
            HttpResponse<byte[]> response = client.send(request, HttpResponse.BodyHandlers.ofByteArray());

            URI uri = URI.create(url);
            List<Header> responseHeaders = new ArrayList<>();
            response.headers().map().forEach((name, values) ->
                    values.forEach(value -> responseHeaders.add(new Header(name, value))));

            // ISO-8859-1, exactly as ExchangeMapper does, so offsets stay byte-accurate.
            byte[] body = response.body();
            int length = Math.min(body.length, HttpExchange.BODY_HEAD_LIMIT);
            String bodyText = new String(body, 0, length, StandardCharsets.ISO_8859_1);

            String contentType = responseHeaders.stream()
                    .filter(h -> h.is("Content-Type")).map(Header::value).findFirst().orElse("");
            int port = uri.getPort() > 0 ? uri.getPort() : ("https".equals(uri.getScheme()) ? 443 : 80);

            return new HttpExchange(
                    "live-" + Integer.toHexString(url.hashCode()), Source.PROXY, Instant.now(), true,
                    "GET", uri.getHost(), port, "https".equals(uri.getScheme()),
                    uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath(),
                    uri.getRawQuery() == null ? "" : uri.getRawQuery(),
                    List.of(new Header("User-Agent", "spidEy-validation/0.2"),
                            new Header("Host", uri.getHost())),
                    "", "",
                    response.statusCode(), responseHeaders, bodyText, contentType,
                    0L, body.length, null);
        } catch (Exception e) {
            System.out.println("    ---  " + url + "  (" + e.getMessage() + ")");
            return null;
        }
    }

    // ------------------------------------------------------------------ output

    private static void printEndpoints(AnalysisResult result) {
        System.out.println("  ENDPOINTS (" + result.templates().size() + ")");
        for (EndpointTemplate template : result.templates()) {
            System.out.printf("    %-7s %-46s hits=%-2d %s%n", template.method(),
                    shorten(template.templatePath(), 46), template.hitCount(),
                    template.isStatic() ? "[static]" : "");
        }
        System.out.println();
    }

    private static void printSurfaces(AnalysisResult result) {
        Map<String, Long> bySkill = result.surfaces().stream()
                .collect(Collectors.groupingBy(Surface::skillId, Collectors.counting()));
        System.out.println("  SURFACES RECOGNISED (" + result.surfaces().size() + ")");
        if (bySkill.isEmpty()) {
            System.out.println("    (none)");
        }
        bySkill.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .forEach(e -> System.out.printf("    %-18s %d endpoint(s)%n", e.getKey(), e.getValue()));
        System.out.println();
    }

    private static void printChecklist(AnalysisResult result) {
        Map<String, EndpointTemplate> byKey = result.templatesByKey();
        System.out.println("  TOP OF CHECKLIST (" + result.checklist().size() + " items)");
        result.checklist().stream().limit(15).forEach(item -> {
            EndpointTemplate endpoint = byKey.get(item.endpointKey());
            System.out.printf("    %4.1f  %-16s %-42s %s%n", item.score(), item.skillId(),
                    shorten(item.title(), 42), endpoint == null ? "" : endpoint.label());
        });
        System.out.println();
    }

    /**
     * The probes that <em>would</em> run, and the ones the policy refuses, without sending any.
     *
     * <p>Printing the refusals is the point: it demonstrates the safety model doing its job on
     * a real site rather than on a fixture.
     */
    private static void printProbePlan(AnalysisResult result) {
        List<ProbeRequest> plan = SafeProbeCatalog.plan(result.templates());
        long allowed = plan.stream()
                .filter(r -> ProbePolicy.check(r, Mode.SAFE_ACTIVE, true).allowed()).count();
        System.out.println("  SAFE-ACTIVE PROBE PLAN (not sent): " + plan.size()
                + " planned, " + allowed + " would pass policy");
        plan.stream().limit(12).forEach(r -> System.out.println("    " + r.summary()));
        if (plan.size() > 12) {
            System.out.println("    … and " + (plan.size() - 12) + " more");
        }
        System.out.println();
    }

    /** Security headers, read straight off the live responses. */
    private static void printHeaderPosture(List<HttpExchange> corpus) {
        HttpExchange page = corpus.stream()
                .filter(e -> e.responseContentType().contains("html"))
                .findFirst().orElse(corpus.get(0));

        Map<String, String> wanted = new LinkedHashMap<>();
        for (String name : List.of("Strict-Transport-Security", "Content-Security-Policy",
                "X-Frame-Options", "X-Content-Type-Options", "Referrer-Policy",
                "Permissions-Policy", "Cross-Origin-Opener-Policy",
                "Access-Control-Allow-Origin", "Server", "X-Powered-By")) {
            wanted.put(name, page.responseHeader(name).orElse(""));
        }
        System.out.println("  SECURITY HEADERS on " + page.path());
        wanted.forEach((name, value) -> System.out.printf("    %-30s %s%n", name,
                value.isEmpty() ? "— absent" : shorten(value, 76)));
        System.out.println();
    }

    private static String shorten(String text, int max) {
        return text.length() <= max ? text : text.substring(0, max - 1) + "…";
    }
}
