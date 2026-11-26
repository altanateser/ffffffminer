package com.ffffff.spidey.model;

/**
 * What produced a checklist item.
 *
 * <p>This is surfaced in the UI rather than kept internal. A tester needs to know at a
 * glance whether an item came from a deterministic rule or from a language model, because
 * the two warrant different amounts of trust.
 */
public enum Origin {
    /** Emitted by a skill's declarative match rules. Reproducible. */
    SKILL_RULE,
    /** Emitted after a safe-active probe confirmed something. */
    SAFE_PROBE,
    /** Proposed by the local LLM. Evidence-checked, but still a suggestion. */
    LLM,
    /** Added by the tester. */
    MANUAL
}
