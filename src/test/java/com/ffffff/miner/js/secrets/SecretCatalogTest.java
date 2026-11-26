package com.ffffff.miner.js.secrets;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SecretCatalogTest {

    private static final RegexEngine ENGINE =
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    private static final PatternSet ALL = SecretCatalog.compile(ENGINE, true);
    private static final PatternSet STRUCTURAL_ONLY = SecretCatalog.compile(ENGINE, false);

    private static Set<String> rulesMatching(PatternSet set, String text) {
        return set.scan(ScanBody.of(text.getBytes(StandardCharsets.ISO_8859_1)))
                .matches().stream()
                .map(PatternSet.PatternMatch::patternId)
                .collect(Collectors.toSet());
    }

    private static List<String> valuesFor(String ruleId, String text) {
        return ALL.scan(ScanBody.of(text.getBytes(StandardCharsets.ISO_8859_1)))
                .matches().stream()
                .filter(m -> m.patternId().equals(ruleId))
                .map(PatternSet.PatternMatch::value)
                .toList();
    }

    @Test
    @DisplayName("every catalogue rule declares literals, so none scans every response")
    void everyRuleIsPrefiltered() {
        // PatternSet.add() enforces this at build time; this asserts the catalogue never
        // reaches for addUnfiltered(), which would cost ~25x throughput per rule.
        for (SecretPattern p : SecretCatalog.patterns()) {
            assertFalse(p.literals().isEmpty(),
                    "rule '" + p.id() + "' declares no prefilter literals");
        }
    }

    @Test
    @DisplayName("rule ids are unique")
    void uniqueIds() {
        long distinct = SecretCatalog.patterns().stream().map(SecretPattern::id).distinct().count();
        assertEquals(SecretCatalog.patterns().size(), distinct);
    }

    @Test
    @DisplayName("every rule's literals actually gate it correctly")
    void literalsAreConsistentWithTheRegex() {
        // A literal that the regex cannot actually require would silently suppress real
        // matches - the worst possible failure mode for a prefilter.
        Map<String, String> samples = Map.ofEntries(
                Map.entry("aws.access-key", "AKIAIOSFODNN7EXAMPLE"),
                Map.entry("github.pat", "ghp_" + "a".repeat(36)),
                Map.entry("gitlab.pat", "glpat-" + "a".repeat(20)),
                Map.entry("slack.token", "xoxb-123456789012-abcdefghijkl"),
                Map.entry("stripe.secret", "sk_live_" + "a".repeat(24)),
                Map.entry("openai.project", "sk-proj-" + "a".repeat(24)),
                Map.entry("anthropic.key", "sk-ant-" + "a".repeat(24)),
                Map.entry("google.api-key", "AIza" + "a".repeat(35)),
                Map.entry("npm.token", "npm_" + "a".repeat(36)),
                Map.entry("jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.abcdefghij"),
                Map.entry("crypto.private-key", "-----BEGIN RSA PRIVATE KEY-----"),
                Map.entry("sendgrid.key", "SG." + "a".repeat(22) + "." + "b".repeat(43)),
                Map.entry("telegram.bot", "123456789:AA" + "a".repeat(33)),
                Map.entry("square.access", "sq0atp-" + "a".repeat(22)),
                Map.entry("shopify.token", "shpat_" + "a".repeat(32)),
                Map.entry("hf.token", "hf_" + "a".repeat(34)));

        for (Map.Entry<String, String> sample : samples.entrySet()) {
            String ruleId = sample.getKey().equals("hf.token") ? "huggingface.token" : sample.getKey();
            String text = "var config = { key: \"" + sample.getValue() + "\" };";
            assertTrue(rulesMatching(ALL, text).contains(ruleId),
                    "rule '" + ruleId + "' did not match its own sample: " + sample.getValue());
        }
    }

    @Test
    @DisplayName("provider formats are matched and the value is extracted cleanly")
    void extractsTheCredentialNotTheSurroundings() {
        String token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8";
        List<String> values = valuesFor("github.pat", "const t = '" + token + "';");
        assertEquals(List.of(token), values, "the quote characters must not be captured");
    }

    @Test
    @DisplayName("structural rules do not fire on ordinary minified JavaScript")
    void noFalsePositivesOnRealisticCode() {
        // The precision claim: on code containing no credentials, the provider tier must
        // be completely silent.
        String bundle = """
                !function(e,t){"object"==typeof exports&&"undefined"!=typeof module?t(exports):
                "function"==typeof define&&define.amd?define(["exports"],t):t(e.lib={})}
                (this,function(e){"use strict";var t=/^[a-z0-9]+$/i,n={version:"4.17.21",
                license:"MIT",main:"index.js"};function r(e){return e.replace(t,"")}
                var contentType="application/json",path="./assets/main.4f3a2b1c.js";
                e.parse=function(s){return JSON.parse(s)};e.VERSION=n.version});
                """;
        Set<String> hits = rulesMatching(STRUCTURAL_ONLY, bundle);
        assertTrue(hits.isEmpty(), "structural rules fired on clean code: " + hits);
    }

    @Test
    @DisplayName("a base64 blob is not mistaken for a credential")
    void base64BlobIsNotASecret() {
        String blob = "var img='data:image/png;base64,"
                + "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='";
        assertTrue(rulesMatching(STRUCTURAL_ONLY, blob).isEmpty());
    }

    @Test
    @DisplayName("a git commit hash is not mistaken for a credential")
    void commitHashIsNotASecret() {
        String text = "var BUILD_SHA='a94a8fe5ccb19ba61c4c0873d391e987982fbbd3';";
        assertTrue(rulesMatching(STRUCTURAL_ONLY, text).isEmpty());
    }

    @Test
    @DisplayName("the keyword tier is separable from the provider tier")
    void tiersAreSeparable() {
        String text = "var config={apiKey:\"aG9wZWZ1bGx5UmFuZG9tVmFsdWUxMjM0\"};";

        assertTrue(rulesMatching(ALL, text).contains("generic.assignment"),
                "keyword tier should match an apiKey assignment");
        assertFalse(rulesMatching(STRUCTURAL_ONLY, text).contains("generic.assignment"),
                "structural-only compilation must exclude the keyword tier");
    }

    @Test
    @DisplayName("several distinct providers in one file are all found")
    void multipleProviders() {
        String text = "a='ghp_" + "a".repeat(36) + "';"
                + "b='AKIAIOSFODNN7EXAMPLE';"
                + "c='sk_live_" + "1".repeat(24) + "';"
                + "d='AIza" + "b".repeat(35) + "';";

        Set<String> hits = rulesMatching(STRUCTURAL_ONLY, text);
        assertTrue(hits.contains("github.pat"), hits.toString());
        assertTrue(hits.contains("aws.access-key"), hits.toString());
        assertTrue(hits.contains("stripe.secret"), hits.toString());
        assertTrue(hits.contains("google.api-key"), hits.toString());
    }

    @Test
    @DisplayName("the prefilter eliminates nearly the whole catalogue on clean input")
    void prefilterEffectiveness() {
        PatternSet.Result result = ALL.scan(ScanBody.of(
                "function add(a,b){return a+b}".getBytes(StandardCharsets.ISO_8859_1)));

        // Everything is gated, so a response with no credential-shaped literal should run
        // almost nothing.
        assertTrue(result.stats().patternsRun() <= 2,
                "expected almost no rules to run, got " + result.stats().summary());
        assertTrue(result.matches().isEmpty());
    }
}
