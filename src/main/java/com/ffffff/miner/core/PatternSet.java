package com.ffffff.miner.core;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A collection of detection patterns, scanned efficiently.
 *
 * <p>Each pattern may declare literals it cannot match without. A single
 * {@link AhoCorasick} pass over the body decides which patterns are even worth running,
 * so the cost of adding the 40th high-precision secret pattern is one more entry in a
 * trie rather than one more full scan of every response.
 *
 * <p>Patterns with no declared literal always run - keyword-style patterns genuinely have
 * no mandatory substring - so declaring literals wherever possible is what keeps the set
 * fast.
 */
public final class PatternSet {

    /** One match, tagged with the pattern that produced it. */
    public record PatternMatch(String patternId, RegexEngine.RegexMatch match) {

        public String value() {
            return match.value();
        }

        public MarkerRange range() {
            return match.valueRange();
        }
    }

    /** What a scan cost, for the benchmark and the log. */
    public record ScanStats(int patternsTotal, int patternsRun, int patternsSkipped,
                            int matches, long nanos) {

        public String summary() {
            return patternsRun + "/" + patternsTotal + " patterns run ("
                    + patternsSkipped + " skipped by prefilter), "
                    + matches + " matches in " + (nanos / 1_000_000) + "ms";
        }
    }

    /** A scan result: the matches plus what it cost. */
    public record Result(List<PatternMatch> matches, ScanStats stats) {
    }

    private record Entry(String id,
                         RegexEngine.CompiledPattern pattern,
                         int valueGroup,
                         int[] literalIds,
                         int maxBodyBytes) {

        boolean alwaysRuns() {
            return literalIds.length == 0;
        }
    }

    private final List<Entry> entries;
    private final AhoCorasick prefilter;
    private final int maxMatchesPerPattern;

    private PatternSet(List<Entry> entries, AhoCorasick prefilter, int maxMatchesPerPattern) {
        this.entries = entries;
        this.prefilter = prefilter;
        this.maxMatchesPerPattern = maxMatchesPerPattern;
    }

    public static Builder builder(RegexEngine engine) {
        return new Builder(engine);
    }

    public int size() {
        return entries.size();
    }

    /** Scans a body, running only the patterns the prefilter could not rule out. */
    public Result scan(ScanBody body) {
        long start = System.nanoTime();
        String text = body.text();

        BitSet present = prefilter.literalCount() == 0 ? new BitSet() : prefilter.scan(text);

        List<PatternMatch> matches = new ArrayList<>();
        int run = 0;
        int skipped = 0;

        for (Entry entry : entries) {
            if (!shouldRun(entry, present, body.length())) {
                skipped++;
                continue;
            }
            run++;
            for (RegexEngine.RegexMatch m :
                    entry.pattern().findAll(text, entry.valueGroup(), maxMatchesPerPattern)) {
                matches.add(new PatternMatch(entry.id(), m));
            }
        }

        return new Result(matches, new ScanStats(
                entries.size(), run, skipped, matches.size(), System.nanoTime() - start));
    }

    private static boolean shouldRun(Entry entry, BitSet present, int bodyBytes) {
        // A pattern that fell back to java.util.regex is only safe below its cap.
        if (entry.pattern().isBounded() && bodyBytes > entry.maxBodyBytes()) {
            return false;
        }
        if (entry.alwaysRuns()) {
            return true;
        }
        for (int literalId : entry.literalIds()) {
            if (present.get(literalId)) {
                return true;
            }
        }
        return false;
    }

    /** Which patterns would run against this body, without actually running them. */
    public List<String> plan(ScanBody body) {
        BitSet present = prefilter.literalCount() == 0 ? new BitSet() : prefilter.scan(body.text());
        List<String> out = new ArrayList<>();
        for (Entry entry : entries) {
            if (shouldRun(entry, present, body.length())) {
                out.add(entry.id());
            }
        }
        return out;
    }

    public static final class Builder {

        /** Bodies above this skip patterns that could not compile under RE2. */
        private static final int DEFAULT_BOUNDED_MAX_BYTES = 512 * 1024;

        private final RegexEngine engine;
        private final Map<String, Entry> entries = new LinkedHashMap<>();
        private final AhoCorasick.Builder prefilter = AhoCorasick.builder(true);
        private final Map<String, Integer> literalIds = new LinkedHashMap<>();
        private int maxMatchesPerPattern = 500;

        private Builder(RegexEngine engine) {
            this.engine = engine;
        }

        /**
         * Adds a pattern, gated on literals it cannot match without.
         *
         * <p>At least one literal is <b>required</b>, because an unfiltered pattern is
         * roughly twenty-five times more expensive than a filtered one. Measured over a
         * 4.8&nbsp;MB bundle with 37 patterns: 271&nbsp;MB/s when every pattern declares
         * literals, 11&nbsp;MB/s when just two of them do not. Almost every pattern has
         * mandatory literals, including keyword-style ones - {@code (password|passwd)}
         * cannot match without {@code password} or {@code passwd} appearing - so needing
         * {@link #addUnfiltered} is rare and should feel deliberate.
         *
         * <p>Literals are matched case-insensitively, so a case-insensitive regex is
         * gated correctly.
         *
         * @param valueGroup capture group to extract; 0 for the whole match
         * @param literals   every alternative that could satisfy the pattern; the pattern
         *                   runs if <em>any</em> of them is present
         * @throws IllegalArgumentException if no literals are given
         */
        public Builder add(String id, String regex, int flags, int valueGroup, String... literals) {
            if (literals.length == 0) {
                throw new IllegalArgumentException("pattern '" + id + "' declares no literals. "
                        + "Work out what substring it cannot match without and pass it, or call "
                        + "addUnfiltered() if it genuinely has none.");
            }
            return register(id, regex, flags, valueGroup, literals);
        }

        /**
         * Adds a pattern that runs against <em>every</em> body, with no prefilter.
         *
         * <p>Only for patterns with genuinely no mandatory substring, such as a pure
         * character-class shape. Each one costs a full pass over every response the
         * passive engine sees, so keep the count in single digits.
         */
        public Builder addUnfiltered(String id, String regex, int flags, int valueGroup) {
            return register(id, regex, flags, valueGroup);
        }

        private Builder register(String id, String regex, int flags, int valueGroup, String... literals) {
            if (entries.containsKey(id)) {
                throw new IllegalStateException("duplicate pattern id: " + id);
            }
            int[] ids = new int[literals.length];
            for (int i = 0; i < literals.length; i++) {
                String literal = literals[i].toLowerCase(java.util.Locale.ROOT);
                // Share trie entries between patterns that need the same literal.
                ids[i] = literalIds.computeIfAbsent(literal, prefilter::add);
            }
            entries.put(id, new Entry(id, engine.compile(id, regex, flags),
                    valueGroup, ids, DEFAULT_BOUNDED_MAX_BYTES));
            return this;
        }

        public Builder maxMatchesPerPattern(int max) {
            this.maxMatchesPerPattern = Math.max(1, max);
            return this;
        }

        public PatternSet build() {
            return new PatternSet(List.copyOf(entries.values()), prefilter.build(), maxMatchesPerPattern);
        }
    }
}
