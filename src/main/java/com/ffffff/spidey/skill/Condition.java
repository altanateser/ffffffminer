package com.ffffff.spidey.skill;

/**
 * One {@code verb: operand} pair from a skill's match block, as written.
 *
 * <p>Kept as text rather than compiled at parse time so a skill that names an unknown verb
 * or an uncompilable regex can be reported with the exact line the author wrote, instead of
 * failing somewhere inside the engine.
 */
public record Condition(String verb, String operand) {

    public Condition {
        verb = verb == null ? "" : verb.trim();
        operand = operand == null ? "" : operand;
    }

    @Override
    public String toString() {
        return verb + ": " + operand;
    }
}
