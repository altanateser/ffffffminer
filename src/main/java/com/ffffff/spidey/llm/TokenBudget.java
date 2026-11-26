package com.ffffff.spidey.llm;

/**
 * Token estimation calibrated for HTTP traffic rather than for prose.
 *
 * <p>The usual {@code chars / 4} rule is not merely imprecise here, it is wrong in the
 * dangerous direction. Measured against a real tokeniser, HTTP content runs at roughly two
 * characters per token and base64 at 1.35 - so {@code chars / 4} <em>underestimates</em> a
 * request by about half and a JWT by two thirds. An estimator that says a prompt fits when it
 * does not is worse than none, because Ollama's response to overflow is to silently discard
 * the <em>front</em> of the prompt: the system instructions go first, and the model then
 * free-associates over the remainder with nothing to anchor it.
 *
 * <p>Measured characters per token:
 * <pre>
 *   base64 / JWT / hashes   1.35      URL paths and templates   2.6
 *   raw HTTP headers        2.0       HTML fragments            2.5
 *   JSON bodies             2.2       English prose             6.0
 * </pre>
 */
public final class TokenBudget {

    /** What sort of text is being measured. Picking the wrong one costs a factor of three. */
    public enum Kind {
        BASE64_OR_HEX(1.35),
        HTTP_HEADERS(2.0),
        JSON_BODY(2.2),
        HTML_XML(2.5),
        URL_PATH(2.6),
        PROSE(6.0),
        /** Anything unclassified. Deliberately pessimistic. */
        MIXED(2.0);

        private final double charsPerToken;

        Kind(double charsPerToken) {
            this.charsPerToken = charsPerToken;
        }

        public double charsPerToken() {
            return charsPerToken;
        }
    }

    /**
     * Share of the context window given to content.
     *
     * <p>The remainder holds the system prompt and, more importantly, the generation. Filling
     * the window with input leaves the model no room to answer.
     */
    public static final double CONTENT_SHARE = 0.65;

    private TokenBudget() {
    }

    public static int estimate(String text, Kind kind) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        return (int) Math.ceil(text.length() / kind.charsPerToken());
    }

    /** Estimates by inspecting the text, for input whose kind is not known up front. */
    public static int estimate(String text) {
        return estimate(text, classify(text));
    }

    /**
     * Guesses the kind from the text.
     *
     * <p>Only the high-density case really needs detecting: a long run of base64 or hex costs
     * three times what prose does, and it is exactly what a JWT-carrying request is full of.
     */
    public static Kind classify(String text) {
        if (text == null || text.isEmpty()) {
            return Kind.MIXED;
        }
        int sampled = Math.min(text.length(), 512);
        int dense = 0;
        for (int i = 0; i < sampled; i++) {
            char c = text.charAt(i);
            boolean base64ish = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '+' || c == '/' || c == '=' || c == '_' || c == '-';
            if (base64ish) {
                dense++;
            }
        }
        if (dense > sampled * 0.95 && sampled > 40) {
            return Kind.BASE64_OR_HEX;
        }
        if (text.indexOf('{') >= 0 && text.indexOf('"') >= 0) {
            return Kind.JSON_BODY;
        }
        if (text.indexOf('<') >= 0 && text.indexOf('>') >= 0) {
            return Kind.HTML_XML;
        }
        return Kind.MIXED;
    }

    /** Characters that fit in a token allowance, for pre-truncation. */
    public static int charsFor(int tokens, Kind kind) {
        return (int) Math.floor(tokens * kind.charsPerToken());
    }

    /** Tokens available for content in a given window, after instructions and generation. */
    public static int contentAllowance(int contextTokens, int systemPromptTokens, int generationTokens) {
        int budget = (int) (contextTokens * CONTENT_SHARE) - systemPromptTokens - generationTokens;
        return Math.max(512, budget);
    }

    /**
     * Truncates to fit, marking the cut.
     *
     * <p>Truncating here rather than letting the backend do it is the whole point: ours is
     * visible, happens at the end, and says so. Ollama's is silent and takes the front.
     */
    public static String fit(String text, int tokenAllowance, Kind kind) {
        int limit = charsFor(tokenAllowance, kind);
        if (text.length() <= limit) {
            return text;
        }
        return text.substring(0, Math.max(0, limit - 24)) + "\n… [truncated by spidEy]";
    }
}
