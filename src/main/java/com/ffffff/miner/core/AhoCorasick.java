package com.ffffff.miner.core;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Deque;
import java.util.List;

/**
 * Multi-literal substring matcher: finds which of many literals occur in a text, in a
 * single linear pass regardless of how many literals there are.
 *
 * <p>This is the performance foundation of the detection pipeline. Running ~50 secret
 * patterns as ~50 independent regex passes over a multi-megabyte bundle is what makes
 * naive scanners unusable inside a proxy. Nearly every high-precision pattern contains a
 * mandatory literal - {@code ghp_}, {@code AKIA}, {@code xoxb-}, {@code -----BEGIN} - so
 * one pass over the body reports which patterns could <em>possibly</em> match, and only
 * those run their regex. On a typical bundle that is zero or one of them.
 *
 * <p>Built as a full DFA: fail links are resolved into the transition table at
 * construction, so matching is one array lookup per character with no fail-link walking.
 * The table is {@code nodes × 256} ints, which for a few hundred literals is well under a
 * megabyte and is built once at startup.
 *
 * <p>The 256-wide alphabet is correct here because bodies are decoded ISO-8859-1 by
 * {@link ScanBody}, so every char is 0-255. Anything outside that range is folded to a
 * sentinel that no literal contains.
 */
public final class AhoCorasick {

    private static final int ALPHABET = 256;
    /** Out-of-range chars fold here; no literal may contain it. */
    private static final int SENTINEL = 0;

    private final int[] transitions;
    private final int[][] outputs;
    private final int literalCount;
    private final char[] fold;

    private AhoCorasick(int[] transitions, int[][] outputs, int literalCount, char[] fold) {
        this.transitions = transitions;
        this.outputs = outputs;
        this.literalCount = literalCount;
        this.fold = fold;
    }

    public static Builder builder(boolean caseInsensitive) {
        return new Builder(caseInsensitive);
    }

    public int literalCount() {
        return literalCount;
    }

    /**
     * Reports which literals appear in {@code text}.
     *
     * @return a bitset indexed by the literal id returned from {@link Builder#add}
     */
    public BitSet scan(String text) {
        BitSet found = new BitSet(literalCount);
        if (literalCount == 0) {
            return found;
        }
        int node = 0;
        int length = text.length();
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            int symbol = (c < ALPHABET) ? fold[c] : SENTINEL;
            node = transitions[(node << 8) + symbol];
            int[] hits = outputs[node];
            if (hits != null) {
                for (int id : hits) {
                    found.set(id);
                }
            }
        }
        return found;
    }

    /**
     * Counts occurrences of every literal, in one pass.
     *
     * <p>Used by response fingerprinting, which needs counts for ~20 keywords per
     * response. Twenty {@code indexOf} loops would be twenty passes; this is one.
     *
     * @return counts indexed by literal id
     */
    public int[] countAll(String text) {
        int[] counts = new int[literalCount];
        if (literalCount == 0) {
            return counts;
        }
        int node = 0;
        int length = text.length();
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            int symbol = (c < ALPHABET) ? fold[c] : SENTINEL;
            node = transitions[(node << 8) + symbol];
            int[] hits = outputs[node];
            if (hits != null) {
                for (int id : hits) {
                    counts[id]++;
                }
            }
        }
        return counts;
    }

    /** True if any literal occurs. Cheaper than {@link #scan} when only presence matters. */
    public boolean containsAny(String text) {
        if (literalCount == 0) {
            return false;
        }
        int node = 0;
        int length = text.length();
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            int symbol = (c < ALPHABET) ? fold[c] : SENTINEL;
            node = transitions[(node << 8) + symbol];
            if (outputs[node] != null) {
                return true;
            }
        }
        return false;
    }

    /** Constructs the automaton. Not thread-safe; the built automaton is. */
    public static final class Builder {

        private final boolean caseInsensitive;
        private final List<int[]> gotoRows = new ArrayList<>();
        private final List<List<Integer>> nodeOutputs = new ArrayList<>();
        private int literalCount;

        private Builder(boolean caseInsensitive) {
            this.caseInsensitive = caseInsensitive;
            newNode(); // root
        }

        private int newNode() {
            int[] row = new int[ALPHABET];
            Arrays.fill(row, -1);
            gotoRows.add(row);
            nodeOutputs.add(null);
            return gotoRows.size() - 1;
        }

        /**
         * Adds a literal.
         *
         * @return its id, used to index the bitset returned by {@link #scan}
         * @throws IllegalArgumentException if the literal is empty, since an empty
         *                                  literal matches everywhere and would defeat
         *                                  the entire point of prefiltering
         */
        public int add(String literal) {
            if (literal == null || literal.isEmpty()) {
                throw new IllegalArgumentException("a prefilter literal must be non-empty");
            }
            int id = literalCount++;
            int node = 0;
            for (int i = 0; i < literal.length(); i++) {
                int symbol = symbolOf(literal.charAt(i));
                int next = gotoRows.get(node)[symbol];
                if (next == -1) {
                    next = newNode();
                    gotoRows.get(node)[symbol] = next;
                }
                node = next;
            }
            List<Integer> out = nodeOutputs.get(node);
            if (out == null) {
                out = new ArrayList<>(1);
                nodeOutputs.set(node, out);
            }
            out.add(id);
            return id;
        }

        private int symbolOf(char c) {
            if (c >= ALPHABET) {
                throw new IllegalArgumentException(
                        "prefilter literals must be ISO-8859-1; got U+"
                                + Integer.toHexString(c));
            }
            int symbol = caseInsensitive ? Character.toLowerCase(c) : c;
            return (symbol >= ALPHABET) ? SENTINEL : symbol;
        }

        public AhoCorasick build() {
            int nodes = gotoRows.size();
            int[] fail = new int[nodes];
            int[] transitions = new int[nodes * ALPHABET];

            // Depth 1: missing transitions go back to the root.
            Deque<Integer> queue = new ArrayDeque<>();
            int[] root = gotoRows.get(0);
            for (int c = 0; c < ALPHABET; c++) {
                int next = root[c];
                if (next == -1) {
                    transitions[c] = 0;
                } else {
                    transitions[c] = next;
                    fail[next] = 0;
                    queue.add(next);
                }
            }

            // BFS: resolve fail links into the table so matching never walks them.
            while (!queue.isEmpty()) {
                int node = queue.poll();
                int[] row = gotoRows.get(node);
                int base = node << 8;
                int failBase = fail[node] << 8;

                for (int c = 0; c < ALPHABET; c++) {
                    int next = row[c];
                    if (next == -1) {
                        transitions[base + c] = transitions[failBase + c];
                    } else {
                        transitions[base + c] = next;
                        fail[next] = transitions[failBase + c];
                        queue.add(next);
                    }
                }

                // Merge outputs along the fail link, so a node reports every literal
                // that ends there including suffixes of longer ones.
                List<Integer> failOutput = nodeOutputs.get(fail[node]);
                if (failOutput != null) {
                    List<Integer> own = nodeOutputs.get(node);
                    if (own == null) {
                        nodeOutputs.set(node, new ArrayList<>(failOutput));
                    } else {
                        for (int id : failOutput) {
                            if (!own.contains(id)) {
                                own.add(id);
                            }
                        }
                    }
                }
            }

            int[][] outputs = new int[nodes][];
            for (int i = 0; i < nodes; i++) {
                List<Integer> out = nodeOutputs.get(i);
                if (out != null && !out.isEmpty()) {
                    int[] ids = new int[out.size()];
                    for (int j = 0; j < ids.length; j++) {
                        ids[j] = out.get(j);
                    }
                    outputs[i] = ids;
                }
            }

            char[] fold = new char[ALPHABET];
            for (int c = 0; c < ALPHABET; c++) {
                char folded = caseInsensitive ? Character.toLowerCase((char) c) : (char) c;
                fold[c] = (folded >= ALPHABET) ? (char) SENTINEL : folded;
            }

            return new AhoCorasick(transitions, outputs, literalCount, fold);
        }
    }
}
