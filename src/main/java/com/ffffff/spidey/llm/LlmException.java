package com.ffffff.spidey.llm;

/**
 * A local backend could not be reached, or answered with something unusable.
 *
 * <p>Deliberately not a checked exception and deliberately not swallowed anywhere: an AI pass
 * that silently produces nothing is indistinguishable from a clean target, which is the worst
 * possible failure mode for a security tool.
 */
public class LlmException extends RuntimeException {

    public LlmException(String message) {
        super(message);
    }

    public LlmException(String message, Throwable cause) {
        super(message, cause);
    }
}
