package com.ffffff.spidey.llm;

import java.util.List;

/**
 * A local model backend.
 *
 * <p>Two implementations rather than one OpenAI-compatible client, because a single client
 * covers about seventy per cent and then breaks on precisely the things this tool needs.
 * Ollama accepts {@code options.num_ctx} on its native endpoint and <em>silently discards</em>
 * it on its {@code /v1} shim; LM Studio has no per-request context parameter at all and needs
 * an explicit preload call instead. Model residency is {@code keep_alive} on one and
 * {@code ttl} on the other. Reasoning arrives as {@code message.thinking} against
 * {@code message.reasoning_content}. None of that is expressible through one adapter without
 * it becoming two adapters wearing a trenchcoat.
 */
public interface LlmClient {

    LlmModel.Backend backend();

    /** The configured base URL, for display and for the loopback assertion. */
    String baseUrl();

    /** True if the backend answered a cheap liveness call. Never throws. */
    boolean isReachable();

    /** Models the backend is offering, or an empty list if it cannot be reached. */
    List<LlmModel> models();

    /**
     * Runs one schema-constrained completion.
     *
     * <p>Constrained decoding, not prompting-and-hoping: the schema is enforced by the
     * sampler, so a syntactically valid answer is guaranteed by construction rather than by
     * the model's good behaviour. That matters far more at 8-30B than at frontier scale.
     *
     * @throws LlmException if the backend is unreachable, errors, or returns nothing parseable
     */
    LlmResponse complete(LlmRequest request);
}
