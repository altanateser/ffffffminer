package com.ffffff.spidey.probe;

/**
 * How much spidEy is permitted to send.
 *
 * <p>Always visible in the toolbar. A tester who cannot tell at a glance whether a tool is
 * touching the target has to assume the worst, and on a client engagement that means not
 * running it at all.
 */
public enum Mode {

    /** Sends nothing, ever. Analysis only. */
    PASSIVE("Passive", "spidEy sends no traffic at all."),

    /**
     * May send the read-only probe whitelist, in scope, throttled, and logged.
     *
     * <p>The default. Every probe is a request a tester would make by hand in the first five
     * minutes and none carries a payload in any parameter.
     */
    SAFE_ACTIVE("Safe-active", "Read-only probes only, in scope, rate limited, and audited."),

    /**
     * Unlocks the per-item runner.
     *
     * <p>Note what this does <em>not</em> mean: nothing fires automatically. The mode only
     * makes the Run button on a selected checklist item available, and that button still shows
     * the exact requests and asks first.
     */
    ATTACK("Attack", "Per-item payloads may be fired, one item at a time, after confirmation.");

    private final String displayName;
    private final String description;

    Mode(String displayName, String description) {
        this.displayName = displayName;
        this.description = description;
    }

    public String displayName() {
        return displayName;
    }

    public String description() {
        return description;
    }

    public boolean allowsProbes() {
        return this != PASSIVE;
    }

    public boolean allowsAttacks() {
        return this == ATTACK;
    }

    @Override
    public String toString() {
        return displayName;
    }
}
