package com.ffffff.spidey.normalize;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class BodyRetentionTest {

    /** A history shaped like a real one: heavy repeats, slugs that merge, big bodies. */
    private static List<HttpExchange> history() {
        String page = "<html>" + "x".repeat(40_000) + "</html>";
        String gql = "{\"data\":{\"me\":{\"id\":1}}}";
        List<HttpExchange> out = new ArrayList<>();
        for (int i = 0; i < 300; i++) {
            out.add(Fixtures.get("/api/orders/" + i).authenticated().responseType("application/json")
                    .responseBody("{\"id\":" + i + ",\"total\":" + "9".repeat(500) + "}").build());
        }
        // Worded slugs: each slug is its own shape, but the cardinality rule merges them all.
        for (int i = 0; i < 40; i++) {
            out.add(Fixtures.get("/shop/product/item-" + (char) ('a' + i % 26) + "-name" + i)
                    .responseType("text/html").responseBody(page).build());
        }
        for (int i = 0; i < 60; i++) {
            out.add(Fixtures.post("/graphql").json("{\"query\":\"{me{id}}\"}")
                    .responseType("application/json").responseBody(gql).build());
        }
        return out;
    }

    private static List<HttpExchange> retained(List<HttpExchange> history, BodyRetention retention) {
        return history.stream().map(retention::admit).toList();
    }

    @Test
    @DisplayName("every exemplar the normalizer picks still has its response body")
    void exemplarsKeepTheirBodies() {
        List<HttpExchange> history = history();
        List<HttpExchange> kept = retained(history, new BodyRetention());
        Map<String, HttpExchange> original = new java.util.HashMap<>();
        history.forEach(e -> original.put(e.id(), e));
        Map<String, HttpExchange> afterRetention = new java.util.HashMap<>();
        kept.forEach(e -> afterRetention.put(e.id(), e));

        for (EndpointTemplate template : TemplateBuilder.build(kept)) {
            for (String id : template.exampleExchangeIds()) {
                assertEquals(original.get(id).responseBody(), afterRetention.get(id).responseBody(),
                        "exemplar " + id + " of " + template.label() + " lost its body");
            }
        }
    }

    @Test
    @DisplayName("analysis output is identical with and without retention")
    void detectionIsUnchanged() {
        RuleEngine engine = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));
        List<HttpExchange> history = history();

        AnalysisResult full = engine.analyze(history);
        AnalysisResult lean = engine.analyze(retained(history, new BodyRetention()));

        assertEquals(ids(full), ids(lean), "dropping bodies must not change a single checklist item");
        assertEquals(full.checklist().stream().map(ChecklistItem::score).toList(),
                lean.checklist().stream().map(ChecklistItem::score).toList(), "nor any score");
        assertEquals(full.templates().stream().map(EndpointTemplate::statuses).toList(),
                lean.templates().stream().map(EndpointTemplate::statuses).toList(),
                "aggregates come from every request, body or not");
    }

    @Test
    @DisplayName("memory kept stays flat as the history grows; what grows is what is dropped")
    void keptMemoryIsBounded() {
        long[] small = keptAndDropped(40);
        long[] large = keptAndDropped(800);

        System.out.printf("%n  40 product pages:  kept %5d KB, dropped %6d KB%n", small[0] / 1024, small[1] / 1024);
        System.out.printf("  800 product pages: kept %5d KB, dropped %6d KB%n", large[0] / 1024, large[1] / 1024);

        // Twenty times the traffic. Kept memory must not follow it - that was the whole problem.
        assertEquals(small[0], large[0], "kept bytes must not grow with history size");
        assertTrue(large[1] > small[1] * 15, "the growth is in what is dropped");
    }

    private static long[] keptAndDropped(int products) {
        String page = "<html>" + "x".repeat(40_000) + "</html>";
        BodyRetention retention = new BodyRetention();
        for (int i = 0; i < products; i++) {
            retention.admit(Fixtures.get("/shop/product/item-" + i + "-blue")
                    .responseType("text/html").responseBody(page).build());
        }
        return new long[]{retention.keptBytes(), retention.droppedBytes()};
    }

    @Test
    @DisplayName("lengths survive even when bodies do not")
    void lengthIsKept() {
        HttpExchange big = Fixtures.get("/a").responseBody("y".repeat(1000)).build();
        HttpExchange stripped = big.withoutResponseBody();

        assertTrue(stripped.responseBody().isEmpty());
        assertEquals(big.responseLength(), stripped.responseLength());
        assertEquals(big.status(), stripped.status());
        assertFalse(stripped.responseHeaders() == null);
    }

    private static List<String> ids(AnalysisResult result) {
        return result.checklist().stream().map(ChecklistItem::id).toList();
    }
}
