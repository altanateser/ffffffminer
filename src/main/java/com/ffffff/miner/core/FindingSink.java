package com.ffffff.miner.core;

/**
 * The only way an engine reports something.
 *
 * <p>Engines must not touch the store, the UI, {@code api.siteMap()} or
 * {@code api.scanner()} directly. Everything funnels through here so that identity,
 * deduplication, persistence and Professional/Community routing are decided in exactly
 * one place.
 */
@FunctionalInterface
public interface FindingSink {

    /**
     * Reports a finding.
     *
     * <p>Implementations must be thread-safe and must not throw: an engine mid-scan
     * cannot do anything useful with a reporting failure, and an exception here would
     * abort a scan over a bookkeeping problem.
     *
     * @return the stored finding, whether newly created or merged into an existing one
     */
    Finding accept(FindingDraft draft);

    /** A sink that discards everything. Useful in tests and for dry-run modes. */
    static FindingSink discarding() {
        return draft -> Finding.from(draft, java.time.Instant.now());
    }
}
