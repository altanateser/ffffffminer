package com.ffffff.miner.param.fingerprint;

import java.util.ArrayList;
import java.util.List;

/**
 * A set of responses believed to be equivalent, and what they have in common.
 *
 * <p>The central trick of parameter mining, and the reason it works on real applications
 * at all: every feature starts out assumed <b>invariant</b>, and is <b>demoted</b> to
 * variant the first time two baseline samples disagree about it. Comparison then only
 * considers features that are still invariant.
 *
 * <p>That means a page with a rotating CSRF token, a timestamp, or a randomised ad slot
 * automatically stops being judged on length, quote count and whatever else that noise
 * moves - without anyone having to configure it. Get this wrong and every bucket looks
 * like a discovery.
 */
public final class ResponseGroup {

    private final boolean[] invariant;
    private final int[] reference;
    private int samples;

    public ResponseGroup() {
        this.invariant = new boolean[ResponseFeatures.slotCount()];
        this.reference = new int[ResponseFeatures.slotCount()];
    }

    public int samples() {
        return samples;
    }

    /**
     * Folds a response into the group, demoting any feature it disagrees about.
     *
     * <p>Also used to absorb a response that turned out to be noise: adding it makes the
     * group tolerant of whatever made it different, so the same noise cannot be
     * rediscovered on the next bucket.
     */
    public synchronized void add(ResponseFeatures features) {
        int[] values = features.values();
        if (samples == 0) {
            System.arraycopy(values, 0, reference, 0, values.length);
            java.util.Arrays.fill(invariant, true);
            samples = 1;
            return;
        }
        for (int slot = 0; slot < invariant.length; slot++) {
            if (invariant[slot] && reference[slot] != values[slot]) {
                invariant[slot] = false;
            }
        }
        samples++;
    }

    /** True if the candidate agrees on every feature the group still considers stable. */
    public synchronized boolean matches(ResponseFeatures candidate) {
        if (samples == 0) {
            return true;
        }
        int[] values = candidate.values();
        for (int slot = 0; slot < invariant.length; slot++) {
            if (invariant[slot] && reference[slot] != values[slot]) {
                return false;
            }
        }
        return true;
    }

    /** Slots on which a candidate differs, for the diagnostics panel and finding detail. */
    public synchronized List<String> differences(ResponseFeatures candidate) {
        List<String> out = new ArrayList<>();
        int[] values = candidate.values();
        for (int slot = 0; slot < invariant.length; slot++) {
            if (invariant[slot] && reference[slot] != values[slot]) {
                out.add(ResponseFeatures.slotName(slot)
                        + ": " + reference[slot] + " -> " + values[slot]);
            }
        }
        return out;
    }

    /**
     * How many features are still stable.
     *
     * <p>A group that has been beaten down to almost nothing cannot distinguish anything,
     * and continuing to mine against it produces noise rather than findings. The engine
     * aborts below a floor rather than pretending.
     */
    public synchronized int strength() {
        int count = 0;
        for (boolean stable : invariant) {
            if (stable) {
                count++;
            }
        }
        return count;
    }

    /** Names of the features still considered stable. */
    public synchronized List<String> stableFeatures() {
        List<String> out = new ArrayList<>();
        for (int slot = 0; slot < invariant.length; slot++) {
            if (invariant[slot]) {
                out.add(ResponseFeatures.slotName(slot));
            }
        }
        return out;
    }

    /** A copy, so a speculative comparison cannot disturb the real baseline. */
    public synchronized ResponseGroup copy() {
        ResponseGroup clone = new ResponseGroup();
        System.arraycopy(invariant, 0, clone.invariant, 0, invariant.length);
        System.arraycopy(reference, 0, clone.reference, 0, reference.length);
        clone.samples = samples;
        return clone;
    }

    @Override
    public synchronized String toString() {
        return "ResponseGroup(samples=" + samples + ", stable=" + strength()
                + "/" + invariant.length + ")";
    }
}
