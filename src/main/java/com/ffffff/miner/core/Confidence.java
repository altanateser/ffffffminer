package com.ffffff.miner.core;

/**
 * How sure we are. Mirrors Burp's {@code AuditIssueConfidence}.
 *
 * <p>Declared most-confident first so ordinal order sorts correctly.
 */
public enum Confidence {
    CERTAIN("Certain"),
    FIRM("Firm"),
    TENTATIVE("Tentative");

    private final String displayName;

    Confidence(String displayName) {
        this.displayName = displayName;
    }

    public String displayName() {
        return displayName;
    }

    public static Confidence parse(String name, Confidence fallback) {
        for (Confidence c : values()) {
            if (c.name().equalsIgnoreCase(name) || c.displayName.equalsIgnoreCase(name)) {
                return c;
            }
        }
        return fallback;
    }
}
