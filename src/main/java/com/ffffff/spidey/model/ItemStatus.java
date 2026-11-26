package com.ffffff.spidey.model;

/**
 * Where a checklist item stands.
 *
 * <p>{@link #NOT_APPLICABLE} and {@link #FALSE_POSITIVE} are deliberately distinct.
 * "Not applicable" means the test does not make sense here; "false positive" means the
 * detector was wrong. Only the second is a bug report against a skill, and keeping them
 * separate is what lets the skill pack improve over time.
 */
public enum ItemStatus {
    TODO("To do"),
    IN_PROGRESS("In progress"),
    DONE("Done"),
    NOT_APPLICABLE("N/A"),
    CONFIRMED("Confirmed"),
    FALSE_POSITIVE("False positive");

    private final String displayName;

    ItemStatus(String displayName) {
        this.displayName = displayName;
    }

    public String displayName() {
        return displayName;
    }

    /** True once the tester has dealt with this item, whatever the verdict. */
    public boolean isClosed() {
        return this == DONE || this == NOT_APPLICABLE || this == CONFIRMED || this == FALSE_POSITIVE;
    }

    public static ItemStatus parse(String name, ItemStatus fallback) {
        for (ItemStatus s : values()) {
            if (s.name().equalsIgnoreCase(name) || s.displayName.equalsIgnoreCase(name)) {
                return s;
            }
        }
        return fallback;
    }
}
