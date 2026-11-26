package com.ffffff.miner.js.secrets;

/**
 * Shannon entropy over a string's character distribution.
 *
 * <p>Only used for the heuristic tier. Structural rules match a provider's own credential
 * format, so their prefix already carries the evidence and entropy adds nothing but a way
 * to reject real tokens that happen to be unlucky.
 *
 * <p>Upstream js-miner hardcoded a threshold of 3.5 with no way to change it, which is
 * both too low for long values (a lowercase English sentence reaches ~4.0) and too high
 * for short ones (an 8-character random token tops out around 3.0). The threshold is now
 * configurable, and the length-aware mode below adjusts for that skew.
 */
public final class ShannonEntropy {

    private ShannonEntropy() {
    }

    /** Bits of entropy per character. Maximum is log2(distinct characters). */
    public static double of(String value) {
        if (value == null || value.isEmpty()) {
            return 0.0;
        }
        int[] counts = new int[128];
        int[] wide = null;
        int length = value.length();

        for (int i = 0; i < length; i++) {
            char c = value.charAt(i);
            if (c < 128) {
                counts[c]++;
            } else {
                if (wide == null) {
                    wide = new int[65536 - 128];
                }
                wide[c - 128]++;
            }
        }

        double entropy = 0.0;
        for (int count : counts) {
            if (count > 0) {
                double p = (double) count / length;
                entropy -= p * log2(p);
            }
        }
        if (wide != null) {
            for (int count : wide) {
                if (count > 0) {
                    double p = (double) count / length;
                    entropy -= p * log2(p);
                }
            }
        }
        return entropy;
    }

    /**
     * Whether a value looks random enough to be a credential.
     *
     * <p>With {@code lengthAware}, short values must clear a higher bar. A six-character
     * string simply cannot reach 3.5 bits however random it is - the maximum for six
     * distinct characters is log2(6) &asymp; 2.58 - so a flat threshold silently rejects
     * every short token while a lowered one floods on ordinary words. Scaling by the
     * theoretical maximum for that length is what makes one threshold work across both.
     */
    public static boolean isHighEntropy(String value, double threshold, boolean lengthAware) {
        if (value == null || value.isEmpty()) {
            return false;
        }
        double entropy = of(value);
        if (!lengthAware) {
            return entropy >= threshold;
        }

        // Ceiling for a string of this length: you cannot have more distinct characters
        // than characters.
        double ceiling = log2(Math.min(value.length(), 95));
        if (ceiling <= 0) {
            return false;
        }
        // Require the same fraction of the achievable maximum that the flat threshold
        // represents against a healthy 64-character alphabet.
        double required = Math.min(threshold, ceiling * (threshold / log2(64)));
        return entropy >= required;
    }

    private static double log2(double value) {
        return Math.log(value) / Math.log(2);
    }
}
