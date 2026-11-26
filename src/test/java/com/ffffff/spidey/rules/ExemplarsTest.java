package com.ffffff.spidey.rules;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.llm.Redactor;
import com.ffffff.spidey.llm.SurfacePacker;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExemplarsTest {

    private static AnalysisResult analyse(List<HttpExchange> traffic) {
        return RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"))).analyze(traffic);
    }

    @Test
    @DisplayName("exemplars are keyed by endpoint, resolving the earliest observed request")
    void keyedByEndpoint() {
        HttpExchange first = Fixtures.get("/api/orders/1").build();
        HttpExchange second = Fixtures.get("/api/orders/2").build();
        AnalysisResult result = analyse(List.of(first, second));

        Map<String, HttpExchange> byEndpoint = Exemplars.byEndpoint(
                result.templates(), Exemplars.byId(List.of(first, second)));

        String key = result.templates().get(0).key();
        assertEquals(first.id(), byEndpoint.get(key).id());
    }

    @Test
    @DisplayName("regression: the packed AI prompt actually contains the example request")
    void packedPromptCarriesTheRealRequest() {
        HttpExchange exchange = Fixtures.request("PUT", "/api/v2/users/8821").authenticated()
                .json("{\"name\":\"Al\",\"is_admin\":false}").build();
        AnalysisResult result = analyse(List.of(exchange));
        SurfacePacker packer = new SurfacePacker(
                new Redactor(new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"))));

        // The bug: a map keyed by exchange id. Every lookup missed, silently.
        String broken = packer.pack(result.templates(), Exemplars.byId(List.of(exchange)),
                Map.of(), 4000).prompt();
        assertFalse(broken.contains("example request"),
                "documents the failure mode: the wrong key compiles, runs, and finds nothing");

        // The fix: keyed by endpoint, via the one helper production code now uses.
        String fixed = packer.pack(result.templates(),
                Exemplars.byEndpoint(result.templates(), Exemplars.byId(List.of(exchange))),
                Map.of(), 4000).prompt();
        assertTrue(fixed.contains("example request"), fixed);
        assertTrue(fixed.contains("is_admin"),
                "the model must see the real body, which is where the finding is");
        assertTrue(fixed.contains("Authorization: <AUTH>"),
                "and the credential must arrive redacted, with its shape intact");
    }
}
