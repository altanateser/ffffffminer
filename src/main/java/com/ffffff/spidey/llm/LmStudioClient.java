package com.ffffff.spidey.llm;

import com.ffffff.miner.core.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * LM Studio, over its OpenAI-compatible endpoint plus one call that is not.
 *
 * <p>The awkward part is context. LM Studio JIT-loads a model at <b>8192 tokens</b> however
 * large its trained context is, and {@code /v1/chat/completions} has no per-request context
 * parameter, so an over-long prompt is truncated with nothing said. The only fix is an
 * explicit {@code POST /api/v1/models/load} carrying the wanted {@code context_length} before
 * inference. That asymmetry - a preload step Ollama neither needs nor offers - is on its own
 * enough to sink any "one OpenAI client for both backends" design.
 *
 * <p><b>Privacy note this class exists to make visible:</b> LM Studio writes complete request
 * and response bodies, in plaintext, to {@code ~/.lmstudio/server-logs/}, indefinitely.
 * Prompts built from a client's traffic therefore land in a file outside the engagement's
 * data-handling plan. Ollama does not do this. The UI warns when this backend is selected.
 */
public final class LmStudioClient implements LlmClient {

    public static final String DEFAULT_BASE_URL = "http://127.0.0.1:1234";

    /** Where LM Studio keeps every prompt and completion, in the clear. */
    public static final String SERVER_LOG_PATH = "~/.lmstudio/server-logs/";

    private final LocalHttp http;
    private final String baseUrl;

    /** Models already preloaded at a known context, so the call is made once per size. */
    private final Map<String, Integer> preloaded = new java.util.concurrent.ConcurrentHashMap<>();

    public LmStudioClient(LocalHttp http, String baseUrl) {
        this.http = http;
        this.baseUrl = trimSlash(baseUrl == null || baseUrl.isBlank() ? DEFAULT_BASE_URL : baseUrl);
    }

    @Override
    public LlmModel.Backend backend() {
        return LlmModel.Backend.LM_STUDIO;
    }

    @Override
    public String baseUrl() {
        return baseUrl;
    }

    @Override
    public boolean isReachable() {
        return !http.getQuietly(baseUrl + "/v1/models").isBlank();
    }

    @Override
    public List<LlmModel> models() {
        // The native listing carries context length and quantisation; /v1/models carries only
        // ids. Try the richer one and fall back, because /api/v0 is version-dependent.
        List<LlmModel> rich = parseNative(http.getQuietly(baseUrl + "/api/v0/models"));
        if (!rich.isEmpty()) {
            return rich;
        }
        return parseOpenAi(http.getQuietly(baseUrl + "/v1/models"));
    }

    private List<LlmModel> parseNative(String body) {
        List<LlmModel> out = new ArrayList<>();
        if (body.isBlank()) {
            return out;
        }
        try {
            if (!(Json.read(body) instanceof Map<?, ?> root) || !(root.get("data") instanceof List<?> data)) {
                return out;
            }
            for (Object entry : data) {
                if (!(entry instanceof Map<?, ?> model)) {
                    continue;
                }
                // Embedding models cannot chat; offering them in the picker is a trap.
                if ("embeddings".equals(String.valueOf(model.get("type")))) {
                    continue;
                }
                out.add(new LlmModel(
                        String.valueOf(model.get("id")),
                        LlmModel.Backend.LM_STUDIO,
                        asLong(model.get("max_context_length")),
                        false,
                        false,
                        0L));
            }
        } catch (RuntimeException e) {
            return List.of();
        }
        return out;
    }

    private List<LlmModel> parseOpenAi(String body) {
        List<LlmModel> out = new ArrayList<>();
        if (body.isBlank()) {
            return out;
        }
        try {
            if (!(Json.read(body) instanceof Map<?, ?> root) || !(root.get("data") instanceof List<?> data)) {
                return out;
            }
            for (Object entry : data) {
                if (entry instanceof Map<?, ?> model) {
                    String id = String.valueOf(model.get("id"));
                    if (id.contains("embed")) {
                        continue;
                    }
                    out.add(new LlmModel(id, LlmModel.Backend.LM_STUDIO, 0L, false, false, 0L));
                }
            }
        } catch (RuntimeException e) {
            return List.of();
        }
        return out;
    }

    @Override
    public LlmResponse complete(LlmRequest request) {
        preload(request.model(), request.contextTokens());

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", request.model());
        payload.put("temperature", 0);
        payload.put("stream", Boolean.FALSE);
        if (request.maxOutputTokens() > 0) {
            payload.put("max_tokens", (long) request.maxOutputTokens());
        }

        if (request.jsonSchema() != null && !request.jsonSchema().isBlank()) {
            Map<String, Object> schema = new LinkedHashMap<>();
            schema.put("name", "spidey_findings");
            schema.put("strict", Boolean.TRUE);
            schema.put("schema", Json.read(request.jsonSchema()));
            payload.put("response_format", Map.of("type", "json_schema", "json_schema", schema));
        }

        List<Object> messages = new ArrayList<>();
        if (!request.systemPrompt().isBlank()) {
            messages.add(Map.of("role", "system", "content", request.systemPrompt()));
        }
        messages.add(Map.of("role", "user", "content", request.userPrompt()));
        payload.put("messages", messages);

        String raw = http.postJson(baseUrl + "/v1/chat/completions", Json.writeCompact(payload),
                request.timeout());
        Map<String, Object> root = Json.readObject(raw);

        String content = "";
        String reasoning = "";
        String finish = "";
        if (root.get("choices") instanceof List<?> choices && !choices.isEmpty()
                && choices.get(0) instanceof Map<?, ?> choice) {
            finish = choice.get("finish_reason") == null ? "" : String.valueOf(choice.get("finish_reason"));
            if (choice.get("message") instanceof Map<?, ?> message) {
                content = message.get("content") == null ? "" : String.valueOf(message.get("content"));
                // LM Studio's name for what Ollama calls "thinking".
                reasoning = message.get("reasoning_content") == null
                        ? "" : String.valueOf(message.get("reasoning_content"));
            }
        }

        int promptTokens = 0;
        int outputTokens = 0;
        if (root.get("usage") instanceof Map<?, ?> usage) {
            promptTokens = (int) asLong(usage.get("prompt_tokens"));
            outputTokens = (int) asLong(usage.get("completion_tokens"));
        }
        return new LlmResponse(content, reasoning, 0L, 0L, 0L, promptTokens, outputTokens, finish);
    }

    /**
     * Loads a model at an explicit context length.
     *
     * <p>Best effort: the endpoint is version-dependent, and a failure here is not fatal -
     * it only means the model stays at LM Studio's 8192 default, which the packer's budget
     * already respects.
     */
    private void preload(String model, int contextTokens) {
        Integer already = preloaded.get(model);
        if (already != null && already >= contextTokens) {
            return;
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", model);
        payload.put("context_length", (long) contextTokens);
        http.postJsonQuietly(baseUrl + "/api/v1/models/load", Json.writeCompact(payload));
        preloaded.put(model, contextTokens);
    }

    private static long asLong(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    private static String trimSlash(String url) {
        String trimmed = url.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }
}
