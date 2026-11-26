package com.ffffff.miner.core;

import java.util.Objects;

/**
 * Everything the UI needs to know about a scan, without knowing what it does.
 *
 * <p>This is the seam that keeps {@code ui} and {@code menu} independent of
 * {@code param} and {@code js}: an engine registers a descriptor, and the context menu
 * and settings panel build themselves from the registry. Adding a scan requires no UI
 * change at all - upstream param-miner hand-maintained both its menu and its settings
 * dialog, and both drifted from the actual scan list.
 */
public final class ScanDescriptor {

    /** What a scan needs from the selection before it can be offered. */
    public enum Requirement {
        /** A request is enough (e.g. parameter guessing). */
        REQUEST,
        /** A response body is needed (e.g. JavaScript analysis). */
        RESPONSE,
        /** The user must have highlighted something in a message editor. */
        SELECTION
    }

    private final String id;
    private final String label;
    private final FindingType.Group group;
    private final int order;
    private final Requirement requirement;
    private final boolean expandsSiteMap;
    private final String settingsPrefix;
    private final String description;
    private final ScanLauncher launcher;

    private ScanDescriptor(Builder b) {
        this.id = b.id;
        this.label = b.label;
        this.group = b.group;
        this.order = b.order;
        this.requirement = b.requirement;
        this.expandsSiteMap = b.expandsSiteMap;
        this.settingsPrefix = b.settingsPrefix;
        this.description = b.description;
        this.launcher = b.launcher;
    }

    public static Builder builder(String id, String label) {
        return new Builder(id, label);
    }

    public String id() {
        return id;
    }

    public String label() {
        return label;
    }

    public FindingType.Group group() {
        return group;
    }

    public int order() {
        return order;
    }

    public Requirement requirement() {
        return requirement;
    }

    /**
     * Whether launching from one selected message should pull in every matching entry
     * for that host from the site map.
     *
     * <p>js-miner did this unconditionally, which is right for "analyse this site's
     * JavaScript" and wrong for "guess parameters on this one request".
     */
    public boolean expandsSiteMap() {
        return expandsSiteMap;
    }

    /** Settings namespace whose keys the pre-launch dialog should show. */
    public String settingsPrefix() {
        return settingsPrefix;
    }

    public String description() {
        return description;
    }

    public ScanLauncher launcher() {
        return launcher;
    }

    public static final class Builder {
        private final String id;
        private final String label;
        private FindingType.Group group = FindingType.Group.UTILITY;
        private int order = 100;
        private Requirement requirement = Requirement.REQUEST;
        private boolean expandsSiteMap;
        private String settingsPrefix = "";
        private String description = "";
        private ScanLauncher launcher;

        private Builder(String id, String label) {
            this.id = Objects.requireNonNull(id, "id");
            this.label = Objects.requireNonNull(label, "label");
        }

        public Builder group(FindingType.Group group) {
            this.group = group;
            return this;
        }

        public Builder order(int order) {
            this.order = order;
            return this;
        }

        public Builder requires(Requirement requirement) {
            this.requirement = requirement;
            return this;
        }

        public Builder expandsSiteMap(boolean expands) {
            this.expandsSiteMap = expands;
            return this;
        }

        public Builder settingsPrefix(String prefix) {
            this.settingsPrefix = prefix;
            return this;
        }

        public Builder description(String description) {
            this.description = description;
            return this;
        }

        public Builder launcher(ScanLauncher launcher) {
            this.launcher = launcher;
            return this;
        }

        public ScanDescriptor build() {
            Objects.requireNonNull(launcher, "launcher for " + id);
            return new ScanDescriptor(this);
        }
    }
}
