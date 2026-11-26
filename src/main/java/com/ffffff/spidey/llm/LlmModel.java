package com.ffffff.spidey.llm;

/**
 * One model a local backend is offering.
 *
 * @param id            the name the backend expects back, verbatim
 * @param backend       which server offers it
 * @param contextLength the model's trained context, in tokens
 * @param supportsTools whether the backend advertises tool calling for it
 * @param thinking      whether it emits reasoning before its answer. This is not a
 *                      curiosity: a thinking model that is given a small generation budget
 *                      spends all of it reasoning and returns an <em>empty</em> answer, so
 *                      the budget has to be raised rather than capped
 * @param sizeBytes     on-disk size, shown in the picker so the cost of a choice is visible
 */
public record LlmModel(
        String id,
        Backend backend,
        long contextLength,
        boolean supportsTools,
        boolean thinking,
        long sizeBytes) {

    public enum Backend {
        OLLAMA("Ollama"),
        LM_STUDIO("LM Studio");

        private final String displayName;

        Backend(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    public String label() {
        StringBuilder out = new StringBuilder(id);
        out.append("  (").append(backend.displayName());
        if (contextLength > 0) {
            out.append(", ").append(contextLength / 1024).append("k ctx");
        }
        if (sizeBytes > 0) {
            out.append(", ").append(Math.round(sizeBytes / 1e9 * 10) / 10.0).append(" GB");
        }
        if (thinking) {
            out.append(", thinking");
        }
        out.append(')');
        return out.toString();
    }

    @Override
    public String toString() {
        return label();
    }
}
