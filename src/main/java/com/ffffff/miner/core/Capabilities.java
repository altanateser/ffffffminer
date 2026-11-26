package com.ffffff.miner.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.BurpSuiteEdition;
import burp.api.montoya.core.Version;

/**
 * Which Burp features are actually available in this installation.
 *
 * <p>Exactly five Montoya APIs are Professional-only, established by grepping every
 * {@code [Professional only]} marker across all bundled API sources:
 *
 * <ul>
 *   <li>{@code api.scanner()} - audit issues, passive/active scan checks, report generation
 *   <li>{@code api.collaborator()} - out-of-band interaction detection
 *   <li>{@code api.ai()} - not used by this extension
 *   <li>{@code api.http().createRequestEngine(..)} - the bulk async send pipeline
 *   <li>{@code api.persistence().extensionData()} - project-scoped persistence
 * </ul>
 *
 * <p>Every one has a Community fallback, which is the whole point of this extension.
 * Note that {@code api.http().sendRequest(..)} is <em>not</em> gated and runs at full
 * speed on Community - extensions are not subject to the Intruder throttle.
 *
 * <p>Detection is derived from the reported edition rather than by probing, because
 * probing has side effects: creating a Collaborator client performs a network
 * registration. Individual subsystems still guard their own calls with
 * {@code catch (Throwable)}, since on some builds an unavailable API surfaces as
 * {@code NoClassDefFoundError} rather than a checked exception.
 */
public final class Capabilities {

    private final BurpSuiteEdition edition;
    private final String versionText;
    private final long buildNumber;

    private Capabilities(BurpSuiteEdition edition, String versionText, long buildNumber) {
        this.edition = edition;
        this.versionText = versionText;
        this.buildNumber = buildNumber;
    }

    public static Capabilities detect(MontoyaApi api) {
        BurpSuiteEdition edition = BurpSuiteEdition.COMMUNITY_EDITION;
        String text = "unknown";
        long build = 0L;
        try {
            Version v = api.burpSuite().version();
            edition = v.edition();
            // major()/minor()/build() are deprecated for removal; the API directs us to
            // toString() and buildNumber().
            text = v.toString();
            build = v.buildNumber();
        } catch (Throwable t) {
            // Treat an unreadable version as Community: degrading is always safe,
            // assuming Pro is not.
        }
        return new Capabilities(edition, text, build);
    }

    public BurpSuiteEdition edition() {
        return edition;
    }

    public String versionText() {
        return versionText;
    }

    public long buildNumber() {
        return buildNumber;
    }

    public boolean isProfessional() {
        return edition == BurpSuiteEdition.PROFESSIONAL;
    }

    /** Native audit issues, passive/active scan checks, and report generation. */
    public boolean hasNativeScanner() {
        return isProfessional();
    }

    /** Burp Collaborator. Community falls back to a pluggable OAST provider. */
    public boolean hasCollaborator() {
        return isProfessional();
    }

    /** The async bulk-send engine. Community uses our own pools plus sendRequest. */
    public boolean hasRequestEngine() {
        return isProfessional();
    }

    /**
     * Project-scoped persistence. Community cannot save projects at all, which is why
     * findings go to {@code ~/.ffffffminer/} instead.
     */
    public boolean hasProjectPersistence() {
        return isProfessional();
    }

    /** Compact one-line summary for the startup banner. */
    public String summary() {
        return "scanner=" + yn(hasNativeScanner())
                + " collaborator=" + yn(hasCollaborator())
                + " requestEngine=" + yn(hasRequestEngine())
                + " projectPersistence=" + yn(hasProjectPersistence());
    }

    private static String yn(boolean b) {
        return b ? "yes" : "no";
    }
}
