package com.ffffff.miner.js.framework;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.JsSettings;
import com.ffffff.miner.js.endpoints.DiscoveredEndpointSink;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FrameworkArtifactsAnalyzerTest {

    @TempDir
    Path dir;

    private final List<Finding> reported = new ArrayList<>();
    private SettingsRegistry registry;

    private FrameworkArtifactsAnalyzer analyzer() {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("test");
        registry = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("s.json")), null, log), log);
        new CoreSettings(registry);
        JsSettings js = new JsSettings(registry);
        return new FrameworkArtifactsAnalyzer(
                new DefaultRegexEngine(log), js, DiscoveredEndpointSink.ignoring());
    }

    private void analyze(FrameworkArtifactsAnalyzer analyzer, String url,
                         ContentClassifier.Kind kind, String body) throws Exception {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("test");
        FindingSink sink = draft -> {
            Finding f = Finding.from(draft, java.time.Instant.now());
            reported.add(f);
            return f;
        };
        analyzer.analyze(AnalysisContext.of(url,
                EvidenceRef.none(url, "example.com", 443, true),
                ScanBody.of(body.getBytes(StandardCharsets.ISO_8859_1)),
                kind, sink, registry.snapshot(), log));
    }

    private Finding findingTitled(String title) {
        return reported.stream().filter(f -> f.title().equals(title)).findFirst()
                .orElseThrow(() -> new AssertionError("no finding titled '" + title
                        + "'; got " + reported.stream().map(Finding::title).toList()));
    }

    @Test
    @DisplayName("a Next.js build manifest yields its route list")
    void nextBuildManifest() throws Exception {
        // The highest-value artifact on a Next.js target: every route, including ones
        // nothing links to.
        String manifest = """
                self.__BUILD_MANIFEST={"/":["static/chunks/index.js"],
                "/login":["static/chunks/login.js"],
                "/admin/users/[id]":["static/chunks/admin.js"],
                "/internal/feature-flags":["static/chunks/flags.js"]};
                """;
        analyze(analyzer(), "https://example.com/_next/static/abc/_buildManifest.js",
                ContentClassifier.Kind.JAVASCRIPT, manifest);

        Finding f = findingTitled("Application route manifest");
        List<String> routes = f.evidence().stream().map(Evidence::value).toList();
        assertTrue(routes.contains("/login"), routes.toString());
        assertTrue(routes.contains("/admin/users/[id]"), routes.toString());
        assertTrue(routes.contains("/internal/feature-flags"), routes.toString());
        assertTrue(routes.stream().noneMatch(r -> r.endsWith(".js")),
                "chunk filenames are not routes: " + routes);
    }

    @Test
    @DisplayName("route extraction only runs for files that are actually manifests")
    void manifestDetectionIsFilenameScoped() throws Exception {
        // The same shape in an ordinary bundle must not be reported as a route table.
        analyze(analyzer(), "https://example.com/static/app.js",
                ContentClassifier.Kind.JAVASCRIPT,
                "var map={\"/login\":1,\"/admin\":2};");
        assertTrue(reported.stream().noneMatch(f -> f.title().equals("Application route manifest")),
                "should not treat an ordinary bundle as a manifest");
    }

    @Test
    @DisplayName("inlined build-time environment variables are reported")
    void environmentLeakage() throws Exception {
        analyze(analyzer(), "https://example.com/app.js", ContentClassifier.Kind.JAVASCRIPT, """
                var e={NEXT_PUBLIC_API_URL:"https://api.example.com",
                NEXT_PUBLIC_ANALYTICS_KEY:"abc123def456"};
                const v=import.meta.env.VITE_BACKEND_TOKEN="tok_9f8e7d6c";
                window.REACT_APP_SENTRY_DSN="https://x@sentry.io/1";
                """);

        Finding f = findingTitled("Build-time environment variables");
        String all = String.join(" ", f.evidence().stream().map(Evidence::value).toList());
        assertTrue(all.contains("NEXT_PUBLIC_API_URL"), all);
        assertTrue(all.contains("VITE_BACKEND_TOKEN"), all);
        assertTrue(all.contains("REACT_APP_SENTRY_DSN"), all);
    }

    @Test
    @DisplayName("a declared source map URL is reported - the lead upstream ignores")
    void declaredSourceMap() throws Exception {
        analyze(analyzer(), "https://example.com/app.js", ContentClassifier.Kind.JAVASCRIPT,
                "function a(){}\n//# sourceMappingURL=app.4f3a2b1c.js.map\n");

        Finding f = findingTitled("Source map reference");
        assertTrue(f.evidence().get(0).value().contains("app.4f3a2b1c.js.map"),
                f.evidence().toString());
    }

    @Test
    @DisplayName("a Sentry debug id is recognised")
    void sentryDebugId() throws Exception {
        analyze(analyzer(), "https://example.com/app.js", ContentClassifier.Kind.JAVASCRIPT,
                "e._sentryDebugIds={};e.debugId=\"c0ffee00-dead-beef-cafe-0123456789ab\";");
        Finding f = findingTitled("Source map reference");
        assertTrue(f.evidence().stream()
                .anyMatch(ev -> ev.value().equals("c0ffee00-dead-beef-cafe-0123456789ab")),
                f.evidence().toString());
    }

    @Test
    @DisplayName("an RSC payload is detected and counted")
    void rscPayload() throws Exception {
        analyze(analyzer(), "https://example.com/", ContentClassifier.Kind.HTML,
                "<script>self.__next_f.push([1,\"a:[\\\"$\\\",\\\"div\\\"]\"])</script>"
                        + "<script>self.__next_f.push([1,\"b:{\\\"userId\\\":42}\"])</script>");

        Finding f = findingTitled("React Server Components payload");
        assertEquals("2", f.attributes().get("chunks"));
    }

    @Test
    @DisplayName("a module federation remote is reported")
    void moduleFederation() throws Exception {
        analyze(analyzer(), "https://example.com/app.js", ContentClassifier.Kind.JAVASCRIPT,
                "var remotes={checkout:\"https://checkout.example.com/remoteEntry.js\"};");
        Finding f = findingTitled("Module federation remote");
        assertTrue(f.evidence().get(0).value().contains("remoteEntry.js"));
    }

    @Test
    @DisplayName("ordinary code produces no framework findings")
    void quietOnOrdinaryCode() throws Exception {
        analyze(analyzer(), "https://example.com/lib.js", ContentClassifier.Kind.JAVASCRIPT,
                "export const sum=(a,b)=>a+b;export default {sum};");
        assertTrue(reported.isEmpty(), reported.stream().map(Finding::title).toList().toString());
    }
}
