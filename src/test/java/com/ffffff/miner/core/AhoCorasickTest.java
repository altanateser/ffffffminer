package com.ffffff.miner.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.BitSet;
import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AhoCorasickTest {

    @Test
    @DisplayName("finds every literal present and none that are absent")
    void basicMatching() {
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int ghp = b.add("ghp_");
        int akia = b.add("AKIA");
        int absent = b.add("xoxb-");
        AhoCorasick ac = b.build();

        BitSet found = ac.scan("token=ghp_abc123 and key=AKIAIOSFODNN7EXAMPLE");
        assertTrue(found.get(ghp));
        assertTrue(found.get(akia));
        assertFalse(found.get(absent));
    }

    @Test
    @DisplayName("matches overlapping literals and suffixes of longer ones")
    void overlappingLiterals() {
        // The classic Aho-Corasick correctness case: "she" and "he" both occur in "she",
        // which only works if outputs are merged along fail links.
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int she = b.add("she");
        int he = b.add("he");
        int hers = b.add("hers");
        int his = b.add("his");
        AhoCorasick ac = b.build();

        BitSet found = ac.scan("ushers");
        assertTrue(found.get(she), "she occurs in ushers");
        assertTrue(found.get(he), "he is a suffix of she and must also match");
        assertTrue(found.get(hers), "hers occurs in ushers");
        assertFalse(found.get(his));
    }

    @Test
    @DisplayName("case-insensitive mode folds both the literal and the text")
    void caseInsensitive() {
        AhoCorasick.Builder b = AhoCorasick.builder(true);
        int id = b.add("AKIA");
        AhoCorasick ac = b.build();

        assertTrue(ac.scan("akiaiosfodnn").get(id));
        assertTrue(ac.scan("AKIAIOSFODNN").get(id));
        assertTrue(ac.scan("AkIaIoSf").get(id));
    }

    @Test
    @DisplayName("case-sensitive mode does not fold")
    void caseSensitive() {
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int id = b.add("AKIA");
        AhoCorasick ac = b.build();

        assertTrue(ac.scan("AKIAIOSFODNN").get(id));
        assertFalse(ac.scan("akiaiosfodnn").get(id));
    }

    @Test
    @DisplayName("matches at the very start and very end of the text")
    void boundaries() {
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int id = b.add("abc");
        AhoCorasick ac = b.build();

        assertTrue(ac.scan("abc").get(id));
        assertTrue(ac.scan("abcXXXX").get(id));
        assertTrue(ac.scan("XXXXabc").get(id));
        assertFalse(ac.scan("ab").get(id));
        assertFalse(ac.scan("").get(id));
    }

    @Test
    @DisplayName("handles the full ISO-8859-1 range without falling over")
    void highBytes() {
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int id = b.add("ÿþ");
        AhoCorasick ac = b.build();
        assertTrue(ac.scan("prefixÿþsuffix").get(id));
    }

    @Test
    @DisplayName("characters outside ISO-8859-1 in the haystack do not break matching")
    void outOfRangeHaystackChars() {
        // Bodies are decoded ISO-8859-1 so this should not arise, but a caller passing a
        // UTF-16 string must not corrupt the automaton state.
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        int id = b.add("key");
        AhoCorasick ac = b.build();
        assertTrue(ac.scan("emoji 😀 then key here").get(id));
    }

    @Test
    @DisplayName("an empty or non-Latin-1 literal is rejected at build time")
    void invalidLiterals() {
        // An empty literal matches everywhere and would silently defeat prefiltering.
        assertThrows(IllegalArgumentException.class, () -> AhoCorasick.builder(false).add(""));
        assertThrows(IllegalArgumentException.class, () -> AhoCorasick.builder(false).add(null));
        assertThrows(IllegalArgumentException.class, () -> AhoCorasick.builder(false).add("中"));
    }

    @Test
    @DisplayName("containsAny short-circuits but agrees with scan")
    void containsAnyAgrees() {
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        b.add("alpha");
        b.add("beta");
        AhoCorasick ac = b.build();

        assertTrue(ac.containsAny("xx beta xx"));
        assertFalse(ac.containsAny("nothing here"));
        assertEquals(ac.scan("xx beta xx").isEmpty(), !ac.containsAny("xx beta xx"));
    }

    @Test
    @DisplayName("an empty automaton matches nothing rather than everything")
    void emptyAutomaton() {
        AhoCorasick ac = AhoCorasick.builder(false).build();
        assertTrue(ac.scan("anything at all").isEmpty());
        assertFalse(ac.containsAny("anything at all"));
    }

    @Test
    @DisplayName("agrees with brute-force indexOf on random input")
    void agreesWithBruteForce() {
        // The automaton is intricate enough that a differential test against the obvious
        // implementation is worth more than any number of hand-picked cases.
        Random random = new Random(20260729L);
        List<String> literals = List.of("ghp_", "AKIA", "sk_live_", "xoxb-", "-----BEGIN",
                "aa", "aaa", "ab", "ba", "abab", "zzz");

        AhoCorasick.Builder b = AhoCorasick.builder(false);
        for (String literal : literals) {
            b.add(literal);
        }
        AhoCorasick ac = b.build();

        for (int trial = 0; trial < 500; trial++) {
            StringBuilder sb = new StringBuilder();
            int length = random.nextInt(200);
            for (int i = 0; i < length; i++) {
                sb.append(switch (random.nextInt(6)) {
                    case 0 -> 'a';
                    case 1 -> 'b';
                    case 2 -> 'z';
                    case 3 -> '_';
                    case 4 -> '-';
                    default -> (char) ('A' + random.nextInt(26));
                });
            }
            String text = sb.toString();
            BitSet found = ac.scan(text);

            for (int i = 0; i < literals.size(); i++) {
                boolean expected = text.contains(literals.get(i));
                assertEquals(expected, found.get(i),
                        "literal '" + literals.get(i) + "' in text '" + text + "'");
            }
        }
    }

    @Test
    @DisplayName("scanning is linear, not quadratic, on adversarial repetitive input")
    void linearOnRepetitiveInput() {
        // "aaaa...a" against "aaaa" is where a naive backtracking matcher degrades.
        AhoCorasick.Builder b = AhoCorasick.builder(false);
        b.add("a".repeat(50));
        AhoCorasick ac = b.build();

        String small = "a".repeat(100_000);
        String large = "a".repeat(400_000);

        long tSmall = time(() -> ac.scan(small));
        long tLarge = time(() -> ac.scan(large));

        // 4x the input should be roughly 4x the time. Allow 10x for JIT noise; quadratic
        // behaviour would be ~16x and would blow straight through this.
        assertTrue(tLarge < tSmall * 10 + 50_000_000L,
                "4x input took " + (tLarge / 1_000_000) + "ms vs " + (tSmall / 1_000_000) + "ms");
    }

    private static long time(Runnable work) {
        work.run(); // warm up
        long start = System.nanoTime();
        for (int i = 0; i < 5; i++) {
            work.run();
        }
        return (System.nanoTime() - start) / 5;
    }
}
