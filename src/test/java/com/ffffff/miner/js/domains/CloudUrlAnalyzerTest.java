package com.ffffff.miner.js.domains;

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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CloudUrlAnalyzerTest {

    @TempDir
    Path dir;

    private final List<Finding> reported = new ArrayList<>();

    private List<String> analyse(String body) throws Exception {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("test");
        SettingsRegistry registry = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("s.json")), null, log), log);
        new CoreSettings(registry);
        JsSettings js = new JsSettings(registry);

        FindingSink sink = draft -> {
            Finding f = Finding.from(draft, java.time.Instant.now());
            reported.add(f);
            return f;
        };
        new CloudUrlAnalyzer(new DefaultRegexEngine(log), js).analyze(AnalysisContext.of(
                "https://example.com/app.js",
                EvidenceRef.none("https://example.com/app.js", "example.com", 443, true),
                ScanBody.of(body.getBytes(StandardCharsets.ISO_8859_1)),
                ContentClassifier.Kind.JAVASCRIPT, sink, registry.snapshot(), log));

        return reported.isEmpty() ? List.of()
                : reported.get(0).evidence().stream().map(Evidence::value).toList();
    }

    @Test
    @DisplayName("unescaped dots no longer match arbitrary characters - the js-miner bug")
    void dotsAreEscaped() throws Exception {
        // Upstream's alternation had literal unescaped dots, so s3.amazonaws.com also
        // matched s3Xamazonaws0com. Generating the alternation with Pattern.quote makes
        // that impossible by construction.
        List<String> found = analyse("var a='s3Xamazonaws0com';var b='s3-amazonaws-com';");
        assertTrue(found.isEmpty(), "matched a non-host: " + found);
    }

    @Test
    @DisplayName("real cloud hosts are found across providers")
    void findsRealHosts() throws Exception {
        List<String> found = analyse("""
                var a="https://my-bucket.s3.amazonaws.com/key.json";
                var b="https://data.blob.core.windows.net/container";
                var c="https://files.storage.googleapis.com/x";
                var d="https://cdn.digitaloceanspaces.com/y";
                """);
        assertTrue(found.contains("my-bucket.s3.amazonaws.com"), found.toString());
        assertTrue(found.contains("data.blob.core.windows.net"), found.toString());
        assertTrue(found.contains("files.storage.googleapis.com"), found.toString());
        assertTrue(found.contains("cdn.digitaloceanspaces.com"), found.toString());
    }

    @Test
    @DisplayName("modern platforms upstream predates are covered")
    void modernPlatforms() throws Exception {
        List<String> found = analyse("""
                const s="https://abc.supabase.co/rest/v1";
                const w="https://api.myteam.workers.dev/";
                const r="https://bucket.r2.cloudflarestorage.com/x";
                const v="https://app-preview.vercel.app/";
                """);
        assertTrue(found.stream().anyMatch(h -> h.endsWith("supabase.co")), found.toString());
        assertTrue(found.stream().anyMatch(h -> h.endsWith("workers.dev")), found.toString());
        assertTrue(found.stream().anyMatch(h -> h.contains("r2.cloudflarestorage.com")), found.toString());
        assertTrue(found.stream().anyMatch(h -> h.endsWith("vercel.app")), found.toString());
    }

    @Test
    @DisplayName("the provider is attributed by longest matching suffix")
    void providerAttribution() {
        assertEquals("AWS", CloudUrlAnalyzer.providerFor("bucket.s3.amazonaws.com"));
        assertEquals("Azure", CloudUrlAnalyzer.providerFor("data.blob.core.windows.net"));
        assertEquals("Google Cloud", CloudUrlAnalyzer.providerFor("x.storage.googleapis.com"));
        assertEquals("Cloudflare R2", CloudUrlAnalyzer.providerFor("b.r2.cloudflarestorage.com"));
    }

    @Test
    @DisplayName("ordinary hostnames are not reported")
    void ordinaryHostsIgnored() throws Exception {
        List<String> found = analyse("var a='https://api.example.com/v1';var b='cdn.jsdelivr.net';");
        assertTrue(found.isEmpty(), found.toString());
    }

    @Test
    @DisplayName("duplicates collapse")
    void duplicatesCollapse() throws Exception {
        List<String> found = analyse(
                "a='x.s3.amazonaws.com/1';b='x.s3.amazonaws.com/2';c='x.s3.amazonaws.com/3';");
        assertEquals(1, found.size(), found.toString());
    }

    @Test
    @DisplayName("every provider suffix is a plausible host, so none can match loosely")
    void providerListIsSane() {
        for (String suffix : CloudUrlAnalyzer.PROVIDERS.keySet()) {
            assertTrue(suffix.contains("."), "not a host suffix: " + suffix);
            assertFalse(suffix.startsWith("."), "leading dot: " + suffix);
            assertEquals(suffix.toLowerCase(java.util.Locale.ROOT), suffix,
                    "suffixes must be lowercase for matching: " + suffix);
        }
    }
}
