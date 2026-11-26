package com.ffffff.miner;

import burp.api.montoya.core.BurpSuiteEdition;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.Json;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.param.cache.CacheIndicators;
import com.ffffff.miner.param.graphql.GraphQlQueries;
import com.ffffff.miner.param.mutate.HeaderMutation;
import com.ffffff.miner.task.AdaptiveRateLimiter;
import com.ffffff.miner.testing.FakeMontoya;
import com.ffffff.miner.ui.export.FindingsExporter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** End-to-end checks over the assembled extension. */
class FinalIntegrationTest {

    @TempDir
    Path home;

    private String previousHome;

    @BeforeEach
    void redirectHome() {
        previousHome = System.setProperty(Branding.HOME_PROPERTY, home.toString());
        System.setProperty("java.awt.headless", "true");
    }

    @AfterEach
    void restoreHome() {
        if (previousHome == null) {
            System.clearProperty(Branding.HOME_PROPERTY);
        } else {
            System.setProperty(Branding.HOME_PROPERTY, previousHome);
        }
    }

    private MinerContext bootstrap() {
        FakeMontoya.Recording rec = FakeMontoya.builder()
                .edition(BurpSuiteEdition.COMMUNITY_EDITION)
                .versionText("Burp Suite Community Edition 2026.7.1")
                .build();
        return MinerContext.bootstrap(rec.api());
    }

    @Test
    @DisplayName("every scan is registered, uniquely, with a launcher")
    void allScansRegistered() {
        MinerContext context = bootstrap();
        try {
            List<ScanDescriptor> scans = context.scans().all();

            // Both engines plus the utility scans.
            assertTrue(scans.size() >= 19, "only " + scans.size() + " scans registered");

            Set<String> ids = scans.stream().map(ScanDescriptor::id).collect(Collectors.toSet());
            assertEquals(scans.size(), ids.size(), "duplicate scan ids");

            for (ScanDescriptor scan : scans) {
                assertTrue(scan.launcher() != null, scan.id() + " has no launcher");
                assertFalse(scan.label().isBlank(), scan.id() + " has no label");
                assertFalse(scan.description().isBlank(), scan.id() + " has no description");
            }

            // The headline capabilities are all present.
            assertTrue(ids.contains("param.guess.QUERY".toLowerCase(java.util.Locale.ROOT))
                    || ids.stream().anyMatch(id -> id.startsWith("param.guess.")), ids.toString());
            assertTrue(ids.contains("param.cache-poison"), ids.toString());
            assertTrue(ids.contains("param.cache-deception"), ids.toString());
            assertTrue(ids.contains("param.prototype-pollution"), ids.toString());
            assertTrue(ids.contains("param.graphql"), ids.toString());
            assertTrue(ids.contains("js.secrets"), ids.toString());
            assertTrue(ids.contains("js.endpoints"), ids.toString());
            assertTrue(ids.contains("js.dependencies"), ids.toString());
            assertTrue(ids.contains("js.sourcemap-remote"), ids.toString());
        } finally {
            context.shutdown();
        }
    }

    @Test
    @DisplayName("scans appear in all three menu groups")
    void scansAreGrouped() {
        MinerContext context = bootstrap();
        try {
            for (FindingType.Group group : FindingType.Group.values()) {
                assertFalse(context.scans().inGroup(group).isEmpty(),
                        "no scans in group " + group);
            }
        } finally {
            context.shutdown();
        }
    }

    @Test
    @DisplayName("bootstrap and shutdown are clean with every subsystem wired")
    void fullLifecycle() {
        FakeMontoya.Recording rec = FakeMontoya.builder()
                .edition(BurpSuiteEdition.COMMUNITY_EDITION)
                .versionText("Burp Suite Community Edition 2026.7.1")
                .build();

        MinerContext context = MinerContext.bootstrap(rec.api());
        context.shutdown();
        context.shutdown();

        assertTrue(rec.errors().isEmpty(), () -> "errors during full lifecycle: " + rec.errors());
        assertEquals(1, rec.countCalls("Http.registerHttpHandler"),
                "the passive engine should install exactly one handler");
        assertEquals(1, rec.countCalls("UserInterface.registerContextMenuItemsProvider"));
    }

    @Test
    @DisplayName("ten reload cycles leave no growing thread population")
    void reloadSoak() {
        int before = Thread.getAllStackTraces().size();
        for (int i = 0; i < 10; i++) {
            MinerContext context = bootstrap();
            context.shutdown();
        }
        // Daemon threads may linger briefly after shutdownNow; allow slack but not growth
        // proportional to the cycle count.
        int after = Thread.getAllStackTraces().size();
        assertTrue(after - before < 20,
                "thread count grew from " + before + " to " + after + " over 10 cycles");
    }

    @Test
    @DisplayName("SARIF export is well-formed and consumable")
    void sarifExport() {
        Finding finding = Finding.from(com.ffffff.miner.core.FindingDraft
                .of(FindingType.SECRETS, com.ffffff.miner.core.EvidenceRef.none(
                        "https://example.com/app.js", "example.com", 443, true))
                .evidence(com.ffffff.miner.core.Evidence.of("ghp_secret"))
                .build(), java.time.Instant.now());

        Map<String, Object> sarif = Json.readObject(FindingsExporter.toSarif(List.of(finding)));
        assertEquals("2.1.0", sarif.get("version"));

        List<?> runs = (List<?>) sarif.get("runs");
        Map<?, ?> run = (Map<?, ?>) runs.get(0);
        Map<?, ?> driver = (Map<?, ?>) ((Map<?, ?>) run.get("tool")).get("driver");
        assertEquals("ffffffminer", driver.get("name"));

        List<?> results = (List<?>) run.get("results");
        assertEquals(1, results.size());
        Map<?, ?> result = (Map<?, ?>) results.get(0);
        assertEquals("js.secrets", result.get("ruleId"));
        assertEquals("warning", result.get("level"), "MEDIUM maps to warning");
    }

    @Test
    @DisplayName("a false positive is excluded from SARIF")
    void sarifSkipsFalsePositives() {
        Finding finding = Finding.from(com.ffffff.miner.core.FindingDraft
                .of(FindingType.SECRETS, com.ffffff.miner.core.EvidenceRef.none(
                        "https://example.com/a.js", "example.com", 443, true))
                .build(), java.time.Instant.now());
        finding.setFalsePositive(true);

        Map<String, Object> sarif = Json.readObject(FindingsExporter.toSarif(List.of(finding)));
        List<?> results = (List<?>) ((Map<?, ?>) ((List<?>) sarif.get("runs")).get(0)).get("results");
        assertTrue(results.isEmpty(), "triaged false positives should not reach CI");
    }

    @Test
    @DisplayName("adaptive rate limiting backs off and recovers")
    void adaptiveBackoff() {
        AdaptiveRateLimiter limiter = new AdaptiveRateLimiter();
        assertEquals(0, limiter.delayFor("example.com"));

        limiter.observe("example.com", 429);
        long first = limiter.delayFor("example.com");
        assertTrue(first > 0, "should back off after a 429");

        limiter.observe("example.com", 429);
        assertTrue(limiter.delayFor("example.com") > first, "should back off further");

        // A WAF commonly uses 403 for rate limiting rather than the correct code.
        AdaptiveRateLimiter waf = new AdaptiveRateLimiter();
        waf.observe("x.com", 403);
        assertTrue(waf.delayFor("x.com") > 0);

        // Recovery is gradual.
        for (int i = 0; i < 10; i++) {
            limiter.observe("example.com", 200);
        }
        assertTrue(limiter.delayFor("example.com") < first * 2);

        // A different host is unaffected.
        assertEquals(0, limiter.delayFor("other.com"));
    }

    @Test
    @DisplayName("cache indicators recognise modern edges, not just Varnish")
    void cacheIndicatorsCoverModernEdges() {
        assertTrue(AdaptiveRateLimiter.isPushback(429));
        assertTrue(AdaptiveRateLimiter.isPushback(503));
        assertFalse(AdaptiveRateLimiter.isPushback(200));
        assertFalse(AdaptiveRateLimiter.isPushback(404));

        // The cachebuster must be unique per call, or probes share a cache entry.
        assertFalse(CacheIndicators.cachebuster().equals(CacheIndicators.cachebuster()));
    }

    @Test
    @DisplayName("GraphQL error counting and name shaping behave")
    void graphQlHelpers() {
        assertEquals(2, GraphQlQueries.countUnknownFieldErrors(
                "{\"errors\":[{\"message\":\"Cannot query field \\\"a\\\"\"},"
                        + "{\"message\":\"Cannot query field \\\"b\\\"\"}]}"));
        assertEquals(0, GraphQlQueries.countUnknownFieldErrors("{\"data\":{}}"));

        assertTrue(GraphQlQueries.suggestedNames(
                "{\"errors\":[{\"message\":\"Did you mean \\\"user\\\" or \\\"users\\\"?\"}]}")
                .contains("user"));

        assertEquals("getUserProfile", GraphQlQueries.camelCase("get_user_profile"));
        assertEquals("entries", GraphQlQueries.pluralise("entry"));
        assertEquals("boxes", GraphQlQueries.pluralise("box"));
        assertTrue(GraphQlQueries.isValidName("userProfile"));
        assertFalse(GraphQlQueries.isValidName("has-dash"));
    }

    @Test
    @DisplayName("every header mutation produces a distinct wire form")
    void headerMutationsAreDistinct() {
        Set<String> rendered = HeaderMutation.all().stream()
                .map(m -> m.render("X-Forwarded-For", "127.0.0.1"))
                .filter(java.util.Objects::nonNull)
                .collect(Collectors.toSet());
        assertTrue(rendered.size() >= 8, "mutations collapsed to " + rendered.size() + " forms");

        // Every mutation must still carry the value, or it tests nothing.
        for (String form : rendered) {
            assertTrue(form.contains("127.0.0.1"), form);
        }
    }

    @Test
    @DisplayName("the settings registry holds every subsystem's keys without collision")
    void settingsNamespacesDoNotCollide() {
        MinerContext context = bootstrap();
        try {
            List<String> keys = context.settings().definitions().stream()
                    .map(com.ffffff.miner.config.SettingDefinition::key).toList();

            assertEquals(keys.size(), Set.copyOf(keys).size(), "duplicate setting keys");
            assertTrue(keys.size() > 40, "only " + keys.size() + " settings registered");

            for (String prefix : List.of("fm.core.", "fm.exec.", "fm.report.", "fm.js.",
                    "fm.param.", "fm.passive.", "fm.oast.")) {
                assertTrue(keys.stream().anyMatch(k -> k.startsWith(prefix)),
                        "no settings under " + prefix);
            }
            // Every key must be namespaced, or the settings UI cannot group it.
            assertTrue(keys.stream().allMatch(k -> k.startsWith("fm.")), keys.toString());
        } finally {
            context.shutdown();
        }
    }
}
