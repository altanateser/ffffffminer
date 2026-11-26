package com.ffffff.miner.param.engine;

/**
 * Works out how many names can ride in one request against this particular target.
 *
 * <p>Too small and the scan takes forever; too large and the target rejects the request
 * outright, which looks exactly like a discovery and poisons the whole run. Neither is
 * knowable in advance - it depends on the server, the framework, and any proxy in front
 * of them - so it is measured.
 *
 * <p>Doubles while responses stay indistinguishable from the baseline, and halves on the
 * first confirmed divergence or timeout. The halving is deliberately sticky: once a limit
 * has been found, growing again would rediscover it on every bucket.
 */
public final class BucketSizer {

    private static final long SLOW_ROUND_MILLIS = 5_000;

    private final int hardCap;
    private final int floor;
    private int current;
    private boolean growing = true;
    private int shrinks;

    public BucketSizer(int seed, int hardCap) {
        this.hardCap = Math.max(1, hardCap);
        this.floor = 1;
        this.current = Math.max(1, Math.min(seed, this.hardCap));
    }

    /** Fixed-size mode, for when the operator overrides sizing entirely. */
    public static BucketSizer fixed(int size) {
        BucketSizer sizer = new BucketSizer(size, size);
        sizer.growing = false;
        return sizer;
    }

    public int current() {
        return current;
    }

    public boolean isGrowing() {
        return growing;
    }

    public int shrinkCount() {
        return shrinks;
    }

    /**
     * Reports how a probe at the current size went.
     *
     * @param matchedBaseline whether the response still looked like the baseline
     * @param elapsedMillis   how long the round took
     * @return the size to use next
     */
    public int observe(boolean matchedBaseline, long elapsedMillis) {
        if (!matchedBaseline) {
            // The target noticed. Back off and stop growing - this is the ceiling.
            shrink();
            return current;
        }
        if (elapsedMillis > SLOW_ROUND_MILLIS) {
            // Not rejected, but the request is now large enough to hurt. Same response.
            shrink();
            return current;
        }
        if (growing && current < hardCap) {
            current = Math.min(hardCap, current * 2);
        }
        return current;
    }

    /** Forced reduction, e.g. after a transport error on an oversized request. */
    public void shrink() {
        growing = false;
        if (current > floor) {
            current = Math.max(floor, current / 2);
            shrinks++;
        }
    }

    @Override
    public String toString() {
        return "BucketSizer(size=" + current + ", growing=" + growing + ", shrinks=" + shrinks + ")";
    }
}
