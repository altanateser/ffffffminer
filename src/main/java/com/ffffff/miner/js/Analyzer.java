package com.ffffff.miner.js;

import com.ffffff.miner.core.ContentClassifier;

/**
 * One detection pass over a single response.
 *
 * <p>Analysers are stateless and reused across threads: all per-response state lives in
 * the {@link AnalysisContext}. They are driven by two callers - the passive engine and
 * menu-launched scans - and must behave identically under both.
 *
 * <p>Implementations must not perform I/O unless {@link #sendsRequests()} says so, and
 * must check {@code context.cancellation()} between units of work.
 */
public interface Analyzer {

    /** Stable identifier, used in settings keys and logs. */
    String id();

    /** Human-readable name for the settings UI and the task list. */
    String displayName();

    /** Content kinds this analyser wants. Anything else is skipped before it is called. */
    ContentClassifier.Kind[] accepts();

    /**
     * Whether this analyser makes network requests.
     *
     * <p>Ones that do are excluded from the always-on passive path by default: silently
     * emitting traffic to third parties because someone browsed a page is not acceptable
     * behaviour for a proxy extension.
     */
    default boolean sendsRequests() {
        return false;
    }

    void analyze(AnalysisContext context) throws Exception;
}
