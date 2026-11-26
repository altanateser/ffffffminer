package com.ffffff.spidey.llm;

import com.ffffff.miner.core.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Ollama, driven through its <em>native</em> API.
 *
 * <p>Never {@code /v1}. Ollama's OpenAI-compatible shim accepts an {@code options} block with
 * HTTP 200 and silently discards it, which means {@code num_ctx} cannot be set through it.
 * Combined with 0.32's default of allocating the model's full trained context, that turns
 * every call into a request for tens of gigabytes of KV cache nobody asked for. The native
 * endpoint is the only one that can be driven safely.
 */
public final class OllamaClient implements LlmClient {

    public static final String DEFAULT_BASE_URL = "http://127.0.0.1:11434";

    /** How long to keep a model resident after a call. Long enough to span a batch run. */
    private static final String KEEP_ALIVE = "10m";

    private final LocalHttp http;
    private final String baseUrl;

    public OllamaClient(LocalHttp http, String baseUrl) {
        this.http = http;
        this.baseUrl = trimSlash(baseUrl == null || baseUrl.isBlank() ? DEFAULT_BASE_URL : baseUrl);
    }

    @Override
    public LlmModel.Backend backend() {
        return LlmModel.Backend.OLLAMA;
    }

    @Override
    public String baseUrl() {
        return baseUrl;
    }

    @Override
    public boolean isReachable() {
        return !http.getQuietly(baseUrl + "/api/version").isBlank();
    }

    /**
     * Lists models from {@code /api/tags}.
     *
     * <p>0.32 already includes {@code capabilities} and {@code details.context_length} there,
     * so the per-model {@code /api/show} round trip the published docs imply is unnecessary -
     * which matters when the picker would otherwise fire one call per installed model.
     */
    @Override
    public List<LlmModel> models() {
        String body = http.getQuietly(baseUrl + "/api/tags");
        if (body.isBlank()) {
            return List.of();
        }
        List<LlmModel> out = new ArrayList<>();
        try {
            Object parsed = Json.read(body);
            if (!(parsed instanceof Map<?, ?> root) || !(root.get("models") instanceof List<?> models)) {
                return List.of();
            }
            for (Object entry : models) {
                if (!(entry instanceof Map<?, ?> model)) {
                    continue;
                }
                String id = String.valueOf(model.get("name"));
                List<?> capabilities = model.get("capabilities") instanceof List<?> c ? c : List.of();
                Map<?, ?> details = model.get("details") instanceof Map<?, ?> d ? d : Map.of();
                out.add(new LlmModel(
                        id,
                        LlmModel.Backend.OLLAMA,
                        asLong(details.get("context_length")),
                        capabilities.contains("tools"),
                        capabilities.contains("thinking"),
                        asLong(model.get("size"))));
            }
        } catch (RuntimeException e) {
            return List.of();
        }
        return out;
    }

    @Override
    public LlmResponse complete(LlmRequest request) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", request.model());
        payload.put("stream", Boolean.FALSE);
        payload.put("keep_alive", KEEP_ALIVE);
        // Always explicit. Ollama defaults reasoning on for models that support it, and the
        // flag is accepted and ignored by models that do not - verified on 0.40.13.
        payload.put("think", request.think());

        Map<String, Object> options = new LinkedHashMap<>();
        // Zero temperature and a fixed seed so a re-run over unchanged traffic gives the same
        // checklist. A security tool whose findings shuffle between runs cannot be trusted.
        options.put("temperature", 0);
        options.put("seed", 42L);
        options.put("num_ctx", (long) request.contextTokens());
        if (request.maxOutputTokens() > 0) {
            options.put("num_predict", (long) request.maxOutputTokens());
        }
        payload.put("options", options);

        // format takes a schema *object*, not a string; the sampler is constrained by it.
        if (request.jsonSchema() != null && !request.jsonSchema().isBlank()) {
            payload.put("format", Json.read(request.jsonSchema()));
        }

        List<Object> messages = new ArrayList<>();
        if (!request.systemPrompt().isBlank()) {
            messages.add(Map.of("role", "system", "content", request.systemPrompt()));
        }
        messages.add(Map.of("role", "user", "content", request.userPrompt()));
        payload.put("messages", messages);

        String raw = http.postJson(baseUrl + "/api/chat", Json.writeCompact(payload), request.timeout());
        Map<String, Object> root = Json.readObject(raw);

        Map<?, ?> message = root.get("message") instanceof Map<?, ?> m ? m : Map.of();
        String content = message.get("content") == null ? "" : String.valueOf(message.get("content"));
        String thinking = message.get("thinking") == null ? "" : String.valueOf(message.get("thinking"));

        return new LlmResponse(
                content,
                thinking,
                nanosToMillis(root.get("load_duration")),
                nanosToMillis(root.get("prompt_eval_duration")),
                nanosToMillis(root.get("eval_duration")),
                (int) asLong(root.get("prompt_eval_count")),
                (int) asLong(root.get("eval_count")),
                root.get("done_reason") == null ? "" : String.valueOf(root.get("done_reason")));
    }

    /** Frees VRAM by evicting a model. Called on unload so a 45 GB cache does not linger. */
    public void unload(String model) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("model", model);
        payload.put("keep_alive", 0);
        payload.put("messages", List.of());
        http.postJsonQuietly(baseUrl + "/api/chat", Json.writeCompact(payload));
    }

    /** Ollama reports every duration in nanoseconds. */
    private static long nanosToMillis(Object value) {
        return asLong(value) / 1_000_000L;
    }

    private static long asLong(Object value) {
        return switch (value) {
            case Number n -> n.longValue();
            case String s -> {
                try {
                    yield Long.parseLong(s.trim());
                } catch (NumberFormatException e) {
                    yield 0L;
                }
            }
            case null, default -> 0L;
        };
    }

    private static String trimSlash(String url) {
        String trimmed = url.trim();
        return trimmed.endsWith("/") ? trimmed.substring(0, trimmed.length() - 1) : trimmed;
    }
}
