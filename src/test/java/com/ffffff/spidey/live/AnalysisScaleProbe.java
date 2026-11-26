package com.ffffff.spidey.live;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.normalize.BodyRetention;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfSystemProperty;

import java.util.ArrayList;
import java.util.List;

/** One-off measurement that sizes the live re-analysis design. Opt-in. */
@EnabledIfSystemProperty(named = "spidey.measure", matches = "true")
class AnalysisScaleProbe {

    @Test
    void measure() {
        RuleEngine engine = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("m")));
        for (int size : new int[]{5_000, 20_000, 50_000}) {
            List<HttpExchange> corpus = new ArrayList<>(size);
            BodyRetention retention = new BodyRetention();
            for (int i = 0; i < size; i++) {
                HttpExchange e = switch (i % 5) {
                    case 0 -> Fixtures.get("/api/v2/orders/" + i + "?page=" + (i % 9)).authenticated()
                            .responseType("application/json").responseBody("{\"id\":" + i + ",\"total\":12.5}").build();
                    case 1 -> Fixtures.request("PUT", "/api/v2/users/" + i).authenticated()
                            .json("{\"name\":\"n\",\"role\":\"user\",\"profile\":{\"bio\":\"x\"}}").build();
                    case 2 -> Fixtures.get("/shop/product/item-" + (i % 3000) + "-x")
                            .responseType("text/html").responseBody("<html>" + "y".repeat(8000) + "</html>").build();
                    case 3 -> Fixtures.post("/graphql").json("{\"query\":\"{me{id}}\"}").build();
                    default -> Fixtures.get("/static/app." + (i % 50) + ".js").responseType("application/javascript").build();
                };
                corpus.add(retention.admit(e));
            }
            engine.analyze(corpus); // warm
            long t = System.nanoTime();
            AnalysisResult r = engine.analyze(corpus);
            long ms = (System.nanoTime() - t) / 1_000_000;
            System.out.printf("  %,6d exchanges -> %4d endpoints, %5d items in %5d ms%n",
                    size, r.templates().size(), r.checklist().size(), ms);
        }
    }
}
