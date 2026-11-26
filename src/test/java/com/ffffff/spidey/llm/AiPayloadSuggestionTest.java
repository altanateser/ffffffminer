package com.ffffff.spidey.llm;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.core.DefaultRegexEngine;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What "AI payloads" gets back from the analyzer.
 *
 * <p>The distinction under test is between a model that answered with nothing to add and a
 * call that never worked. Both used to come back as an empty list, so a stopped Ollama or a
 * garbled reply was shown to the tester as "the model had nothing to add".
 */
class AiPayloadSuggestionTest {

    private static final DefaultRegexEngine REGEX =
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    private static final LlmModel MODEL =
            new LlmModel("fake-model", LlmModel.Backend.OLLAMA, 32_768, false, false, 0);

    private static EndpointTemplate endpoint;
    private static ChecklistItem item;

    @BeforeAll
    static void analyse() {
        List<HttpExchange> traffic = new ArrayList<>();
        for (int i = 1; i <= 6; i++) {
            traffic.add(Fixtures.get("/api/v2/users/" + i).authenticated()
                    .responseType("application/json")
                    .responseBody("{\"id\":" + i + ",\"email\":\"u" + i + "@example.com\"}").build());
        }
        AnalysisResult result = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(), REGEX)
                .analyze(traffic);
        item = result.checklist().getFirst();
        endpoint = result.templatesByKey().get(item.endpointKey());
    }

    private static List<Payload> ask(Supplier<LlmResponse> reply) {
        return new AiAnalyzer(new FakeClient(reply), new SurfacePacker(new Redactor(REGEX)))
                .suggestPayloads(endpoint, item, null, null, MODEL);
    }

    private static LlmResponse reply(String content) {
        return new LlmResponse(content, "", 0, 0, 0, 0, 0, "stop");
    }

    @Test
    @DisplayName("valid payloads come back marked AI: and destructive")
    void validReply() {
        List<Payload> payloads = ask(() -> reply("""
                {"payloads":[{"name":"neighbour","value":"7","why":"next id",
                              "where":"path segment after /users/","expect":"another user's email"},
                             {"name":"","value":"0","why":""},
                             {"name":"blank","value":"","why":"dropped"}]}"""));

        assertEquals(2, payloads.size(), payloads.toString());
        assertEquals("AI: neighbour", payloads.get(0).name());
        assertEquals("next id", payloads.get(0).note());
        assertEquals("path segment after /users/", payloads.get(0).where());
        assertEquals("another user's email", payloads.get(0).expect());
        assertEquals("", payloads.get(1).where(), "missing fields are empty, not an error");
        assertEquals("AI: suggested", payloads.get(1).name());
        assertTrue(payloads.stream().allMatch(Payload::destructive),
                "model-authored payloads must never fire without confirmation");
    }

    @Test
    @DisplayName("an empty payloads list is a real 'nothing to add'")
    void emptyListIsNothingToAdd() {
        assertTrue(ask(() -> reply("{\"payloads\":[]}")).isEmpty());
    }

    @Test
    @DisplayName("an unreachable model is reported, not shown as 'nothing to add'")
    void unreachableModelThrows() {
        LlmException e = assertThrows(LlmException.class,
                () -> ask(() -> {
                    throw new LlmException("connection refused");
                }));
        assertTrue(e.getMessage().contains("connection refused"));
    }

    @Test
    @DisplayName("an empty, non-JSON, or wrongly shaped reply is reported")
    void unusableRepliesThrow() {
        assertThrows(LlmException.class, () -> ask(() -> reply("")));
        assertThrows(LlmException.class, () -> ask(() -> reply("Sure! Here are some payloads:")));
        assertThrows(LlmException.class, () -> ask(() -> reply("{\"items\":[]}")));
    }

    @Test
    @DisplayName("a reasoning model gets a finite answer budget and a time limit, so it cannot run forever")
    void thinkingModelsAreBounded() {
        LlmModel thinking = new LlmModel("deepseek-r1:32b", LlmModel.Backend.OLLAMA, 131_072, false, true, 0);
        java.util.concurrent.atomic.AtomicReference<LlmRequest> sent = new java.util.concurrent.atomic.AtomicReference<>();
        LlmClient capturing = new FakeClient(() -> reply("{\"payloads\":[]}")) {
        };
        LlmClient recorder = new LlmClient() {
            public LlmModel.Backend backend() { return capturing.backend(); }
            public String baseUrl() { return capturing.baseUrl(); }
            public boolean isReachable() { return true; }
            public List<LlmModel> models() { return List.of(thinking); }
            public LlmResponse complete(LlmRequest request) {
                sent.set(request);
                return reply("{\"payloads\":[]}");
            }
        };
        new AiAnalyzer(recorder, new SurfacePacker(new Redactor(REGEX)))
                .suggestPayloads(endpoint, item, null, null, thinking);

        LlmRequest request = sent.get();
        assertTrue(request.maxOutputTokens() > 0, "an uncapped request let deepseek-r1 run for 11+ minutes");
        assertTrue(request.contextTokens() > request.maxOutputTokens() + 1000, "room for prompt and answer: no shift");
        assertEquals(false, request.think());
        assertEquals(java.time.Duration.ofMinutes(5), request.timeout());
    }

    @Test
    @DisplayName("an answer cut off at the budget says so, rather than 'not JSON'")
    void cutOffAnswerIsNamed() {
        LlmException e = assertThrows(LlmException.class, () -> ask(() ->
                new LlmResponse("{\"payloads\":[{\"name\":\"a\",\"val", "", 0, 0, 0, 0, 0, "length")));
        assertTrue(e.getMessage().contains("ran out of room"), e.getMessage());
    }

    private static class FakeClient implements LlmClient {
        private final Supplier<LlmResponse> reply;

        FakeClient(Supplier<LlmResponse> reply) {
            this.reply = reply;
        }

        @Override
        public LlmModel.Backend backend() {
            return LlmModel.Backend.OLLAMA;
        }

        @Override
        public String baseUrl() {
            return "http://127.0.0.1:1";
        }

        @Override
        public boolean isReachable() {
            return true;
        }

        @Override
        public List<LlmModel> models() {
            return List.of(MODEL);
        }

        @Override
        public LlmResponse complete(LlmRequest request) {
            return reply.get();
        }
    }
}
