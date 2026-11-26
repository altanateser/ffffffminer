package com.ffffff.miner.core;

/**
 * Finding severity. Mirrors Burp's {@code AuditIssueSeverity} so the Professional
 * reporter can map one-to-one, without {@code core} depending on the scanner API.
 *
 * <p>Declared most-severe first so the natural ordinal order sorts correctly in the
 * findings table.
 */
public enum Severity {
    HIGH("High"),
    MEDIUM("Medium"),
    LOW("Low"),
    INFORMATION("Information");

    private final String displayName;

    Severity(String displayName) {
        this.displayName = displayName;
    }

    public String displayName() {
        return displayName;
    }

    public static Severity parse(String name, Severity fallback) {
        for (Severity s : values()) {
            if (s.name().equalsIgnoreCase(name) || s.displayName.equalsIgnoreCase(name)) {
                return s;
            }
        }
        return fallback;
    }
}
