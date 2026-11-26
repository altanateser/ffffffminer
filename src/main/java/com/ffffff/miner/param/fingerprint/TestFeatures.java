package com.ffffff.miner.param.fingerprint;

/**
 * Builds a {@link ResponseFeatures} from raw slot values.
 *
 * <p>Exists so the search engine can be tested against a simulated target: Montoya's
 * factories are unavailable outside a running Burp, so a test cannot construct a real
 * {@code HttpRequestResponse} to fingerprint. Production code never calls this.
 */
public final class TestFeatures {

    private TestFeatures() {
    }

    public static ResponseFeatures of(int[] values) {
        return ResponseFeatures.fromValues(values);
    }
}
