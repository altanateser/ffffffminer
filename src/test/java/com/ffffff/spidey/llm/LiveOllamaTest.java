package com.ffffff.spidey.llm;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.Skill;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIf;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * End-to-end against a real local Ollama.
 *
 * <p>Skipped, not failed, when no backend is running - CI and other machines must not be held
 * hostage to a 20 GB model being resident. When it does run it is the only test that exercises
 * the parts no fake can: constrained decoding actually constraining, the native API accepting
 * the request shape, durations arriving in nanoseconds, and a real model's output surviving
 * evidence validation.
 */
@EnabledIf("ollamaIsRunning")
class LiveOllamaTest {

    /**
     * Opt-in, like the live-site test: {@code ./build.sh test -Dspidey.liveOllama=true}.
     *
     * <p>It used to run whenever Ollama was up, so an ordinary build drove the tester's GPU
     * through a full AI pass - ten minutes, the last time a batch ran to its time limit.
     */
    static boolean ollamaIsRunning() {
        if (System.getProperty("spidey.liveOllama", "").isBlank()) {
            return false;
        }
        return new OllamaClient(new LocalHttp(), OllamaClient.DEFAULT_BASE_URL).isReachable();
    }

    private static OllamaClient client() {
        return new OllamaClient(new LocalHttp(), OllamaClient.DEFAULT_BASE_URL);
    }

    /** Prefers a fast, non-thinking, tool-capable model; falls back to whatever is installed. */
    private static LlmModel pickModel(List<LlmModel> models) {
        return models.stream().filter(m -> m.id().startsWith("qwen3:30b")).findFirst()
                .or(() -> models.stream().filter(m -> m.id().startsWith("qwen2.5-coder")).findFirst())
                .or(() -> models.stream().filter(m -> !m.thinking()).findFirst())
                .orElse(models.get(0));
    }

    @Test
    @DisplayName("model discovery reads capabilities and context length from /api/tags")
    void discoversModels() {
        List<LlmModel> models = client().models();

        assertFalse(models.isEmpty(), "Ollama is running but reported no models");
        System.out.println("\n  Ollama models:");
        for (LlmModel model : models) {
            System.out.println("    " + model.label());
        }
        assertTrue(models.stream().anyMatch(m -> m.contextLength() > 0),
                "at least one model should report a context length without a per-model /api/show call");
    }

    @Test
    @DisplayName("a schema-constrained call returns parseable, conforming JSON")
    void constrainedDecodingWorks() {
        LlmModel model = pickModel(client().models());
        String schema = SurfacePacker.findingsSchema(List.of("ssrf", "file-upload"));

        LlmResponse response = client().complete(new LlmRequest(
                model.id(),
                "You are a web security analyst. Answer with JSON only.",
                "[1] GET /proxy/fetch\n    query params: url, timeout\n"
                        + SurfacePacker.outputContract(),
                schema,
                8192,
                model.thinking() ? 0 : 800));

        System.out.printf("%n  %s: %d prompt tok, %d out tok, %.1f tok/s, load %d ms%n",
                model.id(), response.promptTokens(), response.outputTokens(),
                response.tokensPerSecond(), response.loadMillis());

        assertFalse(response.content().isBlank(),
                "empty content with finish reason: " + response.finishReason());
        // The schema is enforced by the sampler, so this must parse without repair.
        Object parsed = com.ffffff.miner.core.Json.read(response.content());
        assertNotNull(parsed);
        assertTrue(parsed instanceof Map, "root must be the object the schema demands");
    }

    @Test
    @DisplayName("a full AI pass over real traffic produces only evidence-grounded findings")
    void fullPassIsGrounded() {
        List<Skill> skills = SkillLoader.loadBuiltIns().skills();
        RuleEngine engine = RuleEngine.compile(skills,
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));

        List<HttpExchange> traffic = new ArrayList<>();
        traffic.add(Fixtures.post("/api/v2/checkout").authenticated()
                .json("{\"items\":[{\"sku\":\"x\",\"qty\":1,\"price\":49.99}],\"currency\":\"USD\"}")
                .responseType("application/json").build());
        traffic.add(Fixtures.get("/proxy/fetch?url=https://cdn.example.org/a.png&timeout=5").build());
        traffic.add(Fixtures.request("PUT", "/api/v2/users/8821").authenticated()
                .json("{\"name\":\"Al\",\"role\":\"user\",\"is_admin\":false}").build());
        traffic.add(Fixtures.get("/api/v2/orders/9913").authenticated().status(403)
                .responseType("application/json").build());

        AnalysisResult analysis = engine.analyze(traffic);
        // The production helper, not a hand-rolled copy: a copy is how the key mismatch in the
        // real AI pass went unnoticed.
        Map<String, HttpExchange> byEndpoint = com.ffffff.spidey.rules.Exemplars.byEndpoint(
                analysis.templates(), com.ffffff.spidey.rules.Exemplars.byId(traffic));

        LlmModel model = pickModel(client().models());
        AiAnalyzer analyzer = new AiAnalyzer(client(),
                new SurfacePacker(new Redactor(
                        new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")))));

        AiAnalyzer.Outcome outcome = analyzer.analyze(
                analysis,
                analysis.templates().stream().filter(t -> !t.isStatic()).toList(),
                byEndpoint, skills, model, () -> false,
                p -> System.out.println("    batch " + p.batch() + "/" + p.totalBatches()
                        + " " + p.phase()));

        System.out.printf("%n  AI pass with %s: %d batches, %.1f s, %d prompt tok, %d out tok%n",
                model.id(), outcome.batchesRun(), outcome.millis() / 1000.0,
                outcome.promptTokens(), outcome.outputTokens());
        System.out.println("  accepted " + outcome.items().size()
                + ", rejected " + outcome.rejected().size());
        for (ChecklistItem item : outcome.items()) {
            System.out.println("    + [" + item.skillId() + "] " + item.title());
        }
        for (FindingValidator.Rejection rejection : outcome.rejected()) {
            System.out.println("    - " + rejection.title() + " :: " + rejection.reason());
        }

        assertTrue(outcome.batchesRun() > 0, "the pass should have run at least one batch");

        // The contract that matters: everything that survived is grounded and clearly marked.
        for (ChecklistItem item : outcome.items()) {
            assertTrue(item.origin() == Origin.LLM,
                    "model output must never be presented as a rule detection");
            assertTrue(skills.stream().anyMatch(s -> s.id().equals(item.skillId())),
                    "category must map to a real skill, got: " + item.skillId());
            assertTrue(item.likelihood() < 0.89,
                    "a suggestion must rank below a corroborated detection");
            assertFalse(item.title().isBlank());
        }
    }
}
