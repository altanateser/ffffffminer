package com.ffffff.miner.core;

import java.util.List;

/**
 * Regex compilation and matching, abstracted so the implementation can be chosen per
 * pattern.
 *
 * <p>RE2 is the default because linear-time matching is the only safe way to run many
 * patterns over hostile multi-megabyte input. {@code java.util.regex} backtracking is not
 * a theoretical risk here - it is <em>the</em> classic js-miner failure mode, and it is
 * unrecoverable: {@code Matcher.find()} never checks {@code Thread.interrupted()}, so
 * neither a watchdog nor {@code shutdownNow()} can stop it. One pathological bundle
 * wedges a worker thread for the life of the classloader.
 *
 * <p>RE2 has no lookaround and no backreferences, and several published secret-detection
 * patterns use them. Those fall back to {@code java.util.regex} under a strict body-size
 * cap, so an unbounded hang becomes a skipped check plus a log line.
 */
public interface RegexEngine {

    /** Which implementation actually compiled a pattern. Surfaced in logs and findings. */
    enum Flavor {
        RE2,
        JAVA
    }

    int CASE_INSENSITIVE = 1;
    int MULTILINE = 2;
    int DOTALL = 4;

    /**
     * Compiles a pattern, preferring RE2.
     *
     * @throws IllegalArgumentException if neither implementation can compile it
     */
    CompiledPattern compile(String id, String regex, int flags);

    /** A compiled pattern, safe to share across threads. */
    interface CompiledPattern {

        String id();

        Flavor flavor();

        /**
         * Finds matches.
         *
         * @param text       the haystack, already decoded once by {@link ScanBody}
         * @param group      capture group to extract as the value; 0 for the whole match
         * @param maxMatches hard cap; a minified bundle can otherwise yield six figures
         *                   of matches for one pattern
         */
        List<RegexMatch> findAll(String text, int group, int maxMatches);

        /** True if this pattern is only safe on bodies below a size cap. */
        default boolean isBounded() {
            return flavor() == Flavor.JAVA;
        }
    }

    /**
     * One match.
     *
     * @param start      offset of the whole match
     * @param end        end offset of the whole match, exclusive
     * @param value      the extracted capture group
     * @param valueStart offset of the value, for evidence markers
     * @param valueEnd   end offset of the value, exclusive
     */
    record RegexMatch(int start, int end, String value, int valueStart, int valueEnd) {

        public MarkerRange valueRange() {
            return new MarkerRange(valueStart, valueEnd);
        }
    }
}
