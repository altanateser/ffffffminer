package com.ffffff.miner;

/**
 * Names and identifiers used across the extension.
 *
 * <p>Deliberately free of any Montoya reference so it is safe to touch from a static
 * initialiser: {@code ObjectFactoryLocator.FACTORY} is null until Burp populates it.
 */
public final class Branding {

    /** Extension display name, shown in Extensions -> Installed. */
    public static final String NAME = "ffffffminer";

    /** Caption of our suite tab. Burp's tab bar is cramped, so keep it short. */
    public static final String TAB_CAPTION = "ffffffminer";

    /**
     * Data directory name, created under the user's home.
     *
     * <p>Deliberately not under {@code ~/.BurpSuite/} (where js-miner wrote): that is
     * Burp's directory, Burp may prune it, and our findings should survive a Burp
     * reinstall. On Community there are no project files at all, so this is the only
     * durable record.
     */
    public static final String HOME_DIR_NAME = ".ffffffminer";

    /** System property that overrides the data directory, mainly for tests. */
    public static final String HOME_PROPERTY = "ffffffminer.home";

    /** Every settings key starts with this. See {@code config} for the convention. */
    public static final String SETTING_PREFIX = "fm.";

    /** Prefix for our thread names, so a leak is identifiable in a jstack. */
    public static final String THREAD_PREFIX = "ffffffminer-";

    private Branding() {
    }

    /**
     * Version from the jar manifest's {@code Implementation-Version}, or {@code "dev"}
     * when running from a classes directory (tests, IDE).
     */
    public static String version() {
        Package pkg = Branding.class.getPackage();
        String v = (pkg == null) ? null : pkg.getImplementationVersion();
        return (v == null || v.isBlank()) ? "dev" : v;
    }
}
