package com.ffffff.spidey.rules;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.skill.Skill;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Exercises the shipped skill pack against synthetic traffic.
 *
 * <p>This is the test that matters most. It proves the bundled skills parse, that every
 * regex in them compiles under RE2 - which has no lookaround, so a pattern copied from a
 * blog post can quietly fail - and that a realistic history produces the checklist a tester
 * would expect.
 */
class RuleEngineTest {

    private static RegexEngine engine() {
        return new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    }

    private static RuleEngine builtInEngine() {
        SkillLoader.Loaded loaded = SkillLoader.loadBuiltIns();
        assertTrue(loaded.failures().isEmpty(), "built-in skills must all parse: " + loaded.failures());
        assertFalse(loaded.skills().isEmpty(), "the bundled pack must not be empty");
        RuleEngine ruleEngine = RuleEngine.compile(loaded.skills(), engine());
        assertTrue(ruleEngine.skipped().isEmpty(),
                "every bundled skill must compile under RE2: " + ruleEngine.skipped());
        return ruleEngine;
    }

    private static Set<String> skillsFor(AnalysisResult result, String pathFragment) {
        Set<String> keys = result.templates().stream()
                .filter(t -> t.templatePath().contains(pathFragment))
                .map(com.ffffff.spidey.model.EndpointTemplate::key)
                .collect(Collectors.toSet());
        return result.surfaces().stream()
                .filter(s -> keys.contains(s.endpointKey()))
                .map(com.ffffff.spidey.model.Surface::skillId)
                .collect(Collectors.toSet());
    }

    @Test
    @DisplayName("every bundled skill parses and compiles under RE2")
    void packIsHealthy() {
        RuleEngine ruleEngine = builtInEngine();

        for (var compiled : ruleEngine.skills()) {
            Skill skill = compiled.skill();
            assertFalse(skill.checklist().isEmpty(), skill.id() + " has no checklist entries");
            assertFalse(skill.instructions().isBlank(),
                    skill.id() + " has no markdown body, so the AI pass has nothing to say");
        }
    }

    @Test
    @DisplayName("a multipart upload is recognised and produces upload tests with payloads")
    void detectsFileUpload() {
        AnalysisResult result = builtInEngine().analyze(List.of(
                Fixtures.post("/api/v2/profile/8821/avatar")
                        .authenticated()
                        .multipart("--X\nContent-Disposition: form-data; name=\"file\"; filename=\"pic.png\"\n"
                                + "Content-Type: image/png\n\nPNGDATA\n--X--")
                        .build()));

        assertTrue(skillsFor(result, "/avatar").contains("file-upload"));

        ChecklistItem extBypass = result.checklist().stream()
                .filter(i -> i.testId().equals("ext-bypass")).findFirst().orElse(null);
        assertNotNull(extBypass, "the extension-bypass test should be emitted");
        assertTrue(extBypass.payloads().size() >= 8, "it should carry a real payload set");
        assertTrue(extBypass.payloads().stream().anyMatch(p -> p.value().equals("shell.php.png")));
        assertTrue(extBypass.owaspTags().contains("WSTG-BUSL-09"));
    }

    @Test
    @DisplayName("a GraphQL endpoint is recognised from its body, not just its path")
    void detectsGraphQlFromBody() {
        AnalysisResult result = builtInEngine().analyze(List.of(
                Fixtures.post("/api/data")
                        .json("{\"operationName\":\"Me\",\"query\":\"{me{id email}}\"}")
                        .build()));

        assertTrue(skillsFor(result, "/api/data").contains("graphql"),
                "detection must not depend on the path being /graphql");
        assertTrue(result.checklist().stream().anyMatch(i -> i.testId().equals("introspection")));
    }

    @Test
    @DisplayName("an id in the path makes an IDOR candidate; a static route does not")
    void detectsIdorOnlyWhereThereIsAReference() {
        AnalysisResult result = builtInEngine().analyze(List.of(
                Fixtures.get("/api/orders/9913").authenticated().status(200).build(),
                Fixtures.get("/api/orders/9914").authenticated().status(403).build(),
                Fixtures.get("/api/health").status(200).build()));

        assertTrue(skillsFor(result, "/api/orders/{id}").contains("idor-bola"));
        assertFalse(skillsFor(result, "/api/health").contains("idor-bola"),
                "a static route with no object reference is not an IDOR candidate");
    }

    @Test
    @DisplayName("a slug of words names public content; a slug with digits identifies a record")
    void slugsCountAsReferencesOnlyWhenTheyLookLikeIds() {
        List<HttpExchange> traffic = new java.util.ArrayList<>();
        traffic.addAll(Fixtures.many("/shop/product/*", "grey-tie", "red-shoes", "teal-coat",
                "navy-scarf", "black-belt", "white-cap", "green-sock", "blue-shirt", "pink-hat"));
        traffic.addAll(Fixtures.many("/portal/invoice/*", "inv-1029a", "inv-1030b", "inv-1031c",
                "inv-1032d", "inv-1033e", "inv-1034f", "inv-1035g", "inv-1036h", "inv-1037k"));
        AnalysisResult result = builtInEngine().analyze(traffic);

        assertTrue(result.templates().stream().anyMatch(t -> t.templatePath().equals("/shop/product/{slug}")),
                "precondition: the product pages collapse to one slug endpoint");
        assertTrue(result.templates().stream().anyMatch(t -> t.templatePath().equals("/portal/invoice/{slug}")),
                "precondition: the invoices are a slug too, so the digit rule is what decides: "
                        + result.templates());
        assertFalse(skillsFor(result, "/shop/product/{slug}").contains("idor-bola"),
                "there is no other user's grey-tie to swap to");
        assertTrue(skillsFor(result, "/portal/invoice/").contains("idor-bola"),
                "inv-1029a identifies a record: " + result.templates());
    }

    @Test
    @DisplayName("a url-shaped parameter is flagged for SSRF")
    void detectsSsrfParam() {
        AnalysisResult result = builtInEngine().analyze(List.of(
                Fixtures.get("/proxy/fetch?url=https://example.org&timeout=5").build()));

        assertTrue(skillsFor(result, "/proxy/fetch").contains("ssrf"));
        assertTrue(result.checklist().stream()
                .anyMatch(i -> i.testId().equals("cloud-metadata")
                        && i.payloads().stream().anyMatch(p -> p.value().contains("169.254.169.254"))));
    }

    @Test
    @DisplayName("the 'none' block suppresses a match")
    void noneBlockSuppresses() {
        // file-upload declines static assets. A .js path that mentions "upload" must not match.
        AnalysisResult result = builtInEngine().analyze(List.of(
                Fixtures.get("/static/upload/widget.js").responseType("application/javascript").build()));

        assertFalse(skillsFor(result, "widget.js").contains("file-upload"));
    }

    @Test
    @DisplayName("checklist item ids are deterministic, so a re-run merges instead of duplicating")
    void itemIdsAreDeterministic() {
        List<HttpExchange> traffic = List.of(
                Fixtures.post("/api/v2/profile/1/avatar").multipart("filename=\"a.png\"").build());

        List<String> first = builtInEngine().analyze(traffic).checklist().stream()
                .map(ChecklistItem::id).sorted().toList();
        List<String> second = builtInEngine().analyze(List.of(
                        Fixtures.post("/api/v2/profile/77/avatar").multipart("filename=\"b.png\"").build()))
                .checklist().stream().map(ChecklistItem::id).sorted().toList();

        assertEquals(first, second, "the same endpoint on a later run must produce the same item ids");
    }

    @Test
    @DisplayName("ranking puts the authenticated, state-changing, authz-guarded endpoint on top")
    void rankingPrefersRealSurface() {
        List<HttpExchange> traffic = new ArrayList<>();
        // A high-value target: authenticated, mutating, and an authz boundary demonstrably exists.
        traffic.add(Fixtures.post("/api/v2/profile/8821/avatar").authenticated().status(200)
                .multipart("--X\nContent-Disposition: form-data; name=\"file\"; filename=\"a.png\"\n\nX\n--X--")
                .build());
        traffic.add(Fixtures.post("/api/v2/profile/8822/avatar").authenticated().status(403)
                .multipart("--X\nContent-Disposition: form-data; name=\"file\"; filename=\"b.png\"\n\nX\n--X--")
                .build());
        // A low-value one: unauthenticated GET on a static asset path that still trips a rule.
        traffic.add(Fixtures.get("/assets/img/logo.png?url=x").responseType("image/png").build());

        AnalysisResult result = builtInEngine().analyze(traffic);
        List<ChecklistItem> ranked = result.checklist();
        assertFalse(ranked.isEmpty());

        // Two different high-impact tests on the same guarded endpoint legitimately tie, so
        // asserting which of them is literally first would be testing the tiebreak, not the
        // ranking. What must hold is that the guarded endpoint outranks the static asset.
        String avatarKey = result.templates().stream()
                .filter(t -> t.templatePath().endsWith("/avatar"))
                .findFirst().orElseThrow().key();

        assertEquals(avatarKey, ranked.get(0).endpointKey(),
                "the authenticated, mutating, authz-guarded endpoint must lead the checklist");

        double bestOnAvatar = ranked.stream().filter(i -> i.endpointKey().equals(avatarKey))
                .mapToDouble(ChecklistItem::score).max().orElseThrow();
        double bestElsewhere = ranked.stream().filter(i -> !i.endpointKey().equals(avatarKey))
                .mapToDouble(ChecklistItem::score).max().orElse(0.0);
        assertTrue(bestOnAvatar > bestElsewhere,
                "a static asset must not outrank a real surface: " + bestOnAvatar + " vs " + bestElsewhere);

        // Scores must be monotonically non-increasing across the ranked list.
        for (int i = 1; i < ranked.size(); i++) {
            if (!ranked.get(i - 1).status().isClosed() && !ranked.get(i).status().isClosed()) {
                assertTrue(ranked.get(i - 1).score() >= ranked.get(i).score(),
                        "checklist must be sorted by score");
            }
        }
    }

    @Test
    @DisplayName("confidence rises with corroboration, not with the presence of a filter")
    void confidenceTracksCorroboration() {
        // Three independent upload signals: content type, filename in the body, and the path.
        AnalysisResult strong = builtInEngine().analyze(List.of(
                Fixtures.post("/api/avatar/upload")
                        .multipart("--X\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\n\nX\n--X--")
                        .build()));
        // One signal only: the path looks like an upload, nothing else does.
        AnalysisResult weak = builtInEngine().analyze(List.of(
                Fixtures.get("/media/list").build()));

        double strongLikelihood = strong.surfaces().stream()
                .filter(s -> s.skillId().equals("file-upload"))
                .mapToDouble(com.ffffff.spidey.model.Surface::likelihood).max().orElseThrow();
        double weakLikelihood = weak.surfaces().stream()
                .filter(s -> s.skillId().equals("file-upload"))
                .mapToDouble(com.ffffff.spidey.model.Surface::likelihood).max().orElse(0.0);

        assertTrue(strongLikelihood >= 0.85,
                "three corroborating signals should be near-certain, was " + strongLikelihood);
        assertTrue(weakLikelihood < strongLikelihood,
                "a lone path match must not rank alongside a corroborated detection: "
                        + weakLikelihood + " vs " + strongLikelihood);
    }

    @Test
    @DisplayName("a test with a 'when' is emitted only where it applies")
    void perItemConditionsScopeTests() {
        List<Skill> pack = List.of(com.ffffff.spidey.skill.SkillParser.parse("""
                ---
                id: conditional
                match:
                  any:
                    - response.content_type: "text/html"
                checklist:
                  - id: always
                    title: Always applies
                  - id: only-when-cookie
                    title: Only when a cookie was set
                    when:
                      any:
                        - response.header: "Set-Cookie"
                ---
                body
                """, "test:conditional"));
        RuleEngine ruleEngine = RuleEngine.compile(pack, engine());

        AnalysisResult withCookie = ruleEngine.analyze(List.of(
                Fixtures.get("/a").responseType("text/html").respHeader("Set-Cookie", "s=1").build()));
        AnalysisResult without = ruleEngine.analyze(List.of(
                Fixtures.get("/b").responseType("text/html").build()));

        assertTrue(ids(withCookie).contains("always"));
        assertTrue(ids(withCookie).contains("only-when-cookie"));

        assertTrue(ids(without).contains("always"), "an unconditional test still applies");
        assertFalse(ids(without).contains("only-when-cookie"),
                "a claim the traffic does not support must not be made: one wrong item "
                        + "teaches a tester to skim the rest");
    }

    private static Set<String> ids(AnalysisResult result) {
        return result.checklist().stream().map(ChecklistItem::testId).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("a broken skill is set aside with a reason instead of taking the pack down")
    void brokenSkillIsIsolated() {
        List<Skill> pack = new ArrayList<>(SkillLoader.loadBuiltIns().skills());
        pack.add(com.ffffff.spidey.skill.SkillParser.parse("""
                ---
                id: broken
                match:
                  any:
                    - request.no_such_verb: 'x'
                checklist:
                  - id: t
                    title: T
                ---
                body
                """, "test:broken"));

        RuleEngine ruleEngine = RuleEngine.compile(pack, engine());

        assertTrue(ruleEngine.skipped().containsKey("broken"));
        assertTrue(ruleEngine.skipped().get("broken").contains("unknown verb"),
                ruleEngine.skipped().toString());
        assertFalse(ruleEngine.skills().isEmpty(), "the healthy skills must still be loaded");
    }

    @Test
    @DisplayName("analysis can be cancelled and returns what it found so far")
    void cancellable() {
        List<HttpExchange> traffic = new ArrayList<>();
        for (int i = 0; i < 200; i++) {
            traffic.add(Fixtures.get("/api/orders/" + i + "?url=x").authenticated().build());
        }

        AnalysisResult result = builtInEngine().analyze(traffic, () -> true);

        assertFalse(result.templates().isEmpty(), "templates are built before the cancel check");
        assertTrue(result.checklist().isEmpty(), "cancelling before the first endpoint yields no items");
    }
}
