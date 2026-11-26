package com.ffffff.spidey.llm;

/**
 * One completion to run.
 *
 * @param model          backend-specific model id
 * @param systemPrompt   the skill's markdown body, verbatim
 * @param userPrompt     the packed surface summary
 * @param jsonSchema     a JSON Schema document; the sampler is constrained to it
 * @param contextTokens  the context window to allocate.
 *                       <p>Always set explicitly. Ollama 0.32 defaults {@code num_ctx} to the
 *                       model's <em>full trained context</em>, so a two-token prompt to a
 *                       262k model allocates tens of gigabytes of KV cache - measured at
 *                       45.6 GB for a 18.5 GB model. Sizing this to the actual prompt is the
 *                       difference between a fast call and one that swaps.
 * @param maxOutputTokens generation budget, or 0 for the backend default.
 *                       <p>Must be 0 or generous for a thinking model. Capping it makes the
 *                       model spend the whole budget reasoning and return empty content.
 * @param think          whether a reasoning model should reason before answering.
 *                       <p>Off for every batch call, and sent explicitly because Ollama's default
 *                       is on. Measured on {@code qwen3:30b} for the same question and the same
 *                       answer: 25.4 s and 2,102 generated tokens with it on, 1.7 s and 146 with
 *                       it off. Leaving the default in place made every AI batch fifteen times
 *                       slower for nothing.
 */
public record LlmRequest(
        String model,
        String systemPrompt,
        String userPrompt,
        String jsonSchema,
        int contextTokens,
        int maxOutputTokens,
        boolean think,
        java.time.Duration timeout) {

    public LlmRequest {
        systemPrompt = systemPrompt == null ? "" : systemPrompt;
        userPrompt = userPrompt == null ? "" : userPrompt;
        contextTokens = Math.max(2048, contextTokens);
        maxOutputTokens = Math.max(0, maxOutputTokens);
    }

    public LlmRequest(String model, String systemPrompt, String userPrompt, String jsonSchema,
                      int contextTokens, int maxOutputTokens, boolean think) {
        this(model, systemPrompt, userPrompt, jsonSchema, contextTokens, maxOutputTokens, think, null);
    }

    /** The common case: no reasoning pass. */
    public LlmRequest(String model, String systemPrompt, String userPrompt, String jsonSchema,
                      int contextTokens, int maxOutputTokens) {
        this(model, systemPrompt, userPrompt, jsonSchema, contextTokens, maxOutputTokens, false);
    }
}
