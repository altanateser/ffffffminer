package com.ffffff.spidey.rules;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * A realistic browse of a shop application, end to end.
 *
 * <p>Less a unit test than a acceptance check on the whole pipeline: does a session that
 * looks like half an hour of manual testing produce a checklist a tester would recognise as
 * correct, and is the top of it worth reading? It prints its output so a regression in
 * ranking is visible rather than merely red.
 */
class ShowcaseTest {

    private static List<HttpExchange> shopTraffic() {
        List<HttpExchange> t = new ArrayList<>();

        // Browsing: many product slugs, which must collapse.
        for (String slug : List.of("red-shoes", "blue-hat", "green-sock", "grey-tie", "pink-bag",
                "teal-coat", "black-belt", "white-cap", "brown-boot", "navy-scarf")) {
            t.add(Fixtures.get("/shop/product/" + slug).responseType("text/html").build());
        }
        // Static assets, which must be recognised and pushed down.
        t.add(Fixtures.get("/static/app.4f2a.js").responseType("application/javascript").build());
        t.add(Fixtures.get("/static/app.4f2a.js.map").responseType("application/json").build());

        // Authenticated API surface.
        for (int i = 1; i <= 6; i++) {
            t.add(Fixtures.get("/api/v2/orders/" + (9900 + i)).authenticated()
                    .status(i == 3 ? 403 : 200).responseType("application/json").build());
        }
        t.add(Fixtures.request("PUT", "/api/v2/users/8821").authenticated()
                .json("{\"name\":\"Al\",\"email\":\"a@b.c\",\"role\":\"user\",\"is_admin\":false}")
                .responseType("application/json").build());
        t.add(Fixtures.post("/api/v2/profile/8821/avatar").authenticated()
                .multipart("--X\nContent-Disposition: form-data; name=\"file\"; filename=\"me.png\"\n"
                        + "Content-Type: image/png\n\nPNGDATA\n--X--")
                .status(200).build());
        t.add(Fixtures.post("/graphql").authenticated()
                .json("{\"operationName\":\"Me\",\"query\":\"{me{id email orders{id total}}}\"}")
                .responseType("application/json").build());
        t.add(Fixtures.get("/download?path=invoices/2024-03.pdf&token=abc").authenticated()
                .responseType("application/pdf").build());
        t.add(Fixtures.get("/proxy/fetch?url=https://cdn.example.org/a.png&timeout=5")
                .responseType("image/png").build());
        t.add(Fixtures.post("/api/v2/checkout").authenticated()
                .json("{\"items\":[{\"sku\":\"x\",\"qty\":1,\"price\":49.99}],\"currency\":\"USD\",\"coupon\":\"SAVE10\"}")
                .status(200).responseType("application/json").build());
        t.add(Fixtures.get("/.env").status(404).responseType("text/html").build());
        t.add(Fixtures.get("/actuator/env").status(200).responseType("application/json").build());
        return t;
    }

    @Test
    @DisplayName("a realistic browse produces a ranked checklist a tester would recognise")
    void showcase() {
        SkillLoader.Loaded pack = SkillLoader.loadBuiltIns();
        RuleEngine engine = RuleEngine.compile(pack.skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));

        List<HttpExchange> traffic = shopTraffic();
        AnalysisResult result = engine.analyze(traffic);
        Map<String, EndpointTemplate> byKey = result.templatesByKey();

        System.out.println();
        System.out.printf("  %d exchanges -> %d endpoints -> %d surfaces -> %d checklist items%n%n",
                traffic.size(), result.templates().size(), result.surfaces().size(),
                result.checklist().size());

        System.out.println("  ENDPOINTS");
        for (EndpointTemplate tpl : result.templates()) {
            System.out.printf("    %-7s %-34s hits=%-3d %s%s%n",
                    tpl.method(), tpl.templatePath(), tpl.hitCount(),
                    tpl.authenticated() ? "auth " : "     ",
                    tpl.isStatic() ? "[static]" : "");
        }

        System.out.println();
        System.out.println("  TOP OF CHECKLIST");
        for (ChecklistItem item : result.checklist().stream().limit(15).toList()) {
            EndpointTemplate tpl = byKey.get(item.endpointKey());
            System.out.printf("    %4.1f  %-14s %-38s %s%n",
                    item.score(), item.skillId(), item.title(),
                    tpl == null ? "" : tpl.label());
        }
        System.out.println();

        // The pipeline must actually compress: ten product slugs are one endpoint.
        assertTrue(result.templates().stream()
                        .anyMatch(t -> t.templatePath().equals("/shop/product/{slug}")),
                "product slugs should collapse");
        assertTrue(result.templates().size() < traffic.size(),
                "endpoints must be fewer than requests");

        // The interesting surfaces must all have been found.
        List<String> found = result.surfaces().stream().map(com.ffffff.spidey.model.Surface::skillId)
                .distinct().sorted().toList();
        for (String expected : List.of("file-upload", "graphql", "idor-bola", "mass-assignment",
                "path-traversal", "ssrf", "business-logic", "exposed-files", "rest-api")) {
            assertTrue(found.contains(expected), "expected to find " + expected + ", found " + found);
        }

        // The report is the deliverable; render it here so a regression in its shape is
        // visible in the test output rather than discovered when someone exports one.
        String report = com.ffffff.spidey.report.MarkdownReport.render(
                result, java.time.Instant.parse("2026-08-26T00:00:00Z"), "shop.example.com");
        System.out.println("  ---- REPORT (first 34 lines) ----");
        java.util.Arrays.stream(report.split("\n")).limit(34)
                .forEach(line -> System.out.println("  " + line));
        System.out.println();
        assertTrue(report.contains("## Coverage"));
        assertTrue(report.contains("## Outstanding work"));

        // Nothing from a static asset may reach the top of the list.
        List<ChecklistItem> top10 = result.checklist().stream().limit(10).toList();
        assertTrue(top10.stream().noneMatch(i -> {
            EndpointTemplate tpl = byKey.get(i.endpointKey());
            return tpl != null && tpl.isStatic();
        }), "static assets must not crowd the top of the checklist");
    }
}
