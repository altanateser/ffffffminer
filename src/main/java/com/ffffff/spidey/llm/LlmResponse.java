package com.ffffff.spidey.llm;

/**
 * What a backend returned, plus the numbers needed to show honest progress.
 *
 * @param content     the schema-conforming JSON answer
 * @param thinking    reasoning, already separated by the backend. Ollama 0.32 and later
 *                    return this as its own field, so stripping {@code <think>} tags by regex
 *                    is both unnecessary and a good way to corrupt an answer that legitimately
 *                    mentions them
 * @param loadMillis  time spent loading the model. Reported separately because a cold 30B
 *                    takes ten seconds and a UI that cannot distinguish loading from working
 *                    looks hung
 * @param promptTokens prefill size - the dominant cost at long context
 */
public record LlmResponse(
        String content,
        String thinking,
        long loadMillis,
        long promptMillis,
        long generateMillis,
        int promptTokens,
        int outputTokens,
        String finishReason) {

    public LlmResponse {
        content = content == null ? "" : content;
        thinking = thinking == null ? "" : thinking;
        finishReason = finishReason == null ? "" : finishReason;
    }

    /**
     * True when generation stopped at the budget rather than at a natural end.
     *
     * <p>On a thinking model this is the signature of an answer that never arrived, and the
     * caller should raise the budget rather than report "the model returned nothing".
     */
    public boolean truncated() {
        return "length".equalsIgnoreCase(finishReason);
    }

    public double tokensPerSecond() {
        return generateMillis <= 0 ? 0 : outputTokens * 1000.0 / generateMillis;
    }
}
