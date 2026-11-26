package com.ffffff.miner.js.secrets;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.Severity;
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

class SecretsAnalyzerTest {

    @TempDir
    Path dir;

    private final List<Finding> reported = new ArrayList<>();
    private SettingsRegistry registry;
    private JsSettings jsSettings;

    private SecretsAnalyzer analyzer() {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("test");
        registry = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("s.json")), null, log), log);
        new CoreSettings(registry);
        jsSettings = new JsSettings(registry);
        return new SecretsAnalyzer(new DefaultRegexEngine(log), jsSettings);
    }

    private void analyze(SecretsAnalyzer analyzer, String body) throws Exception {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("test");
        FindingSink sink = draft -> {
            Finding f = Finding.from(draft, java.time.Instant.now());
            reported.add(f);
            return f;
        };
        AnalysisContext context = AnalysisContext.of(
                "https://example.com/app.js",
                EvidenceRef.none("https://example.com/app.js", "example.com", 443, true),
                ScanBody.of(body.getBytes(StandardCharsets.ISO_8859_1)),
                ContentClassifier.Kind.JAVASCRIPT,
                sink, registry.snapshot(), log);
        analyzer.analyze(context);
    }

    @Test
    @DisplayName("a provider token is reported as High and Certain with no entropy check")
    void structuralMatchIsCertain() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        // Deliberately low-entropy but perfectly valid in shape: entropy must not be
        // applied to structural matches or real tokens get discarded.
        analyze(analyzer, "const t='ghp_" + "a".repeat(36) + "';");

        assertEquals(1, reported.size());
        Finding f = reported.get(0);
        assertEquals(Severity.HIGH, f.severity());
        assertEquals(Confidence.CERTAIN, f.confidence());
        assertEquals("github.pat", f.attributes().get("rule"));
        assertEquals("structural", f.attributes().get("tier"));
    }

    @Test
    @DisplayName("each provider gets its own finding, not one merged row")
    void oneFindingPerRule() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, "a='ghp_" + "b".repeat(36) + "';c='AKIAIOSFODNN7EXAMPLE';");

        assertEquals(2, reported.size(), "a GitHub token and an AWS key are separate problems");
        List<String> rules = reported.stream().map(f -> f.attributes().get("rule")).sorted().toList();
        assertEquals(List.of("aws.access-key", "github.pat"), rules);
    }

    @Test
    @DisplayName("repeated matches of one rule consolidate into a single finding")
    void matchesConsolidate() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, "a='ghp_" + "a".repeat(36) + "';b='ghp_" + "b".repeat(36) + "';");

        assertEquals(1, reported.size(), "one rule, one finding");
        assertEquals(2, reported.get(0).evidence().size(), "both tokens are evidence rows");
    }

    @Test
    @DisplayName("identical values are not duplicated in evidence")
    void duplicateValuesCollapse() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        String token = "ghp_" + "c".repeat(36);
        analyze(analyzer, "a='" + token + "';b='" + token + "';c='" + token + "';");

        assertEquals(1, reported.size());
        assertEquals(1, reported.get(0).evidence().size());
    }

    @Test
    @DisplayName("a high-entropy keyword match is Firm, a low-entropy one is Tentative")
    void keywordTierConfidenceTracksEntropy() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, "var c={apiKey:\"Xf7Kq2Lm9Zp4Wb8Nc3Vd6Rt1Yh5Gj0\"};");
        assertEquals(1, reported.size());
        assertEquals(Confidence.FIRM, reported.get(0).confidence());

        reported.clear();
        analyzer = analyzer();
        analyze(analyzer, "var c={apiKey:\"aaaaaaaaaaaaaaab\"};");
        assertEquals(1, reported.size());
        assertEquals(Confidence.TENTATIVE, reported.get(0).confidence());
    }

    @Test
    @DisplayName("obvious placeholders are filtered out of the keyword tier")
    void placeholdersAreFiltered() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, """
                var a={apiKey:"YOUR_API_KEY_HERE"};
                var b={token:"${process.env.TOKEN}"};
                var c={secret:"<your-secret>"};
                var d={password:"changeme123"};
                var e={apiKey:"application/json"};
                """);
        assertTrue(reported.isEmpty(), "placeholders reported: "
                + reported.stream().flatMap(f -> f.evidence().stream().map(Evidence::value)).toList());
    }

    @Test
    @DisplayName("the keyword tier can be turned off without affecting provider matches")
    void keywordTierIsOptional() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        registry.set(jsSettings.heuristicSecrets, false);

        analyze(analyzer, "var c={apiKey:\"Xf7Kq2Lm9Zp4Wb8Nc3Vd6Rt1\"};"
                + "var t='ghp_" + "d".repeat(36) + "';");

        assertEquals(1, reported.size(), "only the provider match should remain");
        assertEquals("github.pat", reported.get(0).attributes().get("rule"));
    }

    @Test
    @DisplayName("evidence markers point at the credential itself")
    void markersLocateTheValue() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        String token = "ghp_" + "e".repeat(36);
        String body = "const t = '" + token + "';";
        analyze(analyzer, body);

        Evidence evidence = reported.get(0).evidence().get(0);
        assertEquals(1, evidence.responseMarkers().size());
        var marker = evidence.responseMarkers().get(0);
        assertEquals(body.indexOf(token), marker.start());
        assertEquals(body.indexOf(token) + token.length(), marker.end());
    }

    @Test
    @DisplayName("clean code produces nothing")
    void cleanCodeIsSilent() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, """
                export function formatDate(d){return d.toISOString().slice(0,10)}
                const CONFIG={endpoint:"/api/v1",timeout:5000,retries:3};
                const MIME="application/json";const BUILD="a94a8fe5ccb19ba61c4c0873";
                """);
        assertTrue(reported.isEmpty(), "false positives: "
                + reported.stream().flatMap(f -> f.evidence().stream().map(Evidence::value)).toList());
    }

    @Test
    @DisplayName("the minimum length setting is honoured")
    void minimumLengthIsHonoured() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        registry.set(jsSettings.minSecretLength, 40);
        analyze(analyzer, "var c={apiKey:\"Xf7Kq2Lm9Zp4Wb8Nc3Vd6Rt1\"};");
        assertTrue(reported.isEmpty(), "a 25-char value should be below a 40-char floor");
    }

    @Test
    @DisplayName("an empty body is handled without error")
    void emptyBody() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, "");
        assertTrue(reported.isEmpty());
    }

    @Test
    @DisplayName("detail text says which tier matched, so triage is possible")
    void detailExplainsTheTier() throws Exception {
        SecretsAnalyzer analyzer = analyzer();
        analyze(analyzer, "const t='ghp_" + "f".repeat(36) + "';");
        assertTrue(reported.get(0).detail().contains("credential format"), reported.get(0).detail());

        reported.clear();
        analyzer = analyzer();
        analyze(analyzer, "var c={apiKey:\"Xf7Kq2Lm9Zp4Wb8Nc3Vd6Rt1Yh5Gj0\"};");
        assertTrue(reported.get(0).detail().contains("keyword proximity"), reported.get(0).detail());
    }

    @Test
    @DisplayName("validation is off by default, since it leaks credentials to third parties")
    void validationDefaultsOff() {
        analyzer();
        assertFalse(registry.get(jsSettings.validateSecrets),
                "verifying a credential transmits it to its provider; that must be opt-in");
    }
}
