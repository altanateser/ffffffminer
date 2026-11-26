package com.ffffff.miner.task;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Backs off automatically when a host starts pushing back.
 *
 * <p>Both upstream tools assume a target that will not fight back. Real ones do: a WAF or
 * an edge rate limiter starts returning 429 or 403, and a scanner that keeps hammering
 * gets three bad outcomes at once - it gets blocked, it produces garbage findings because
 * every response now looks identical, and it makes a nuisance of itself on someone's
 * production infrastructure.
 *
 * <p>Multiplicative increase on push-back, exponential decay on success, so a transient
 * spike costs a short slowdown while sustained push-back settles into a sustainable rate.
 */
public final class AdaptiveRateLimiter {

    /** Delay applied after the first push-back. */
    private static final long INITIAL_BACKOFF_MILLIS = 250;
    private static final long MAX_BACKOFF_MILLIS = 30_000;
    /** Successes needed at the current delay before it is halved. */
    private static final int SUCCESSES_TO_RECOVER = 10;

    private static final class HostState {
        volatile long backoffMillis;
        final AtomicLong consecutiveSuccesses = new AtomicLong();
        final AtomicLong pushbacks = new AtomicLong();
    }

    private final Map<String, HostState> hosts = new ConcurrentHashMap<>();
    private volatile boolean enabled = true;

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /** Current extra delay for a host, in milliseconds. */
    public long delayFor(String host) {
        if (!enabled) {
            return 0;
        }
        HostState state = hosts.get(key(host));
        return (state == null) ? 0 : state.backoffMillis;
    }

    /**
     * Records how a host answered.
     *
     * @param statusCode the response status, or -1 for a transport failure
     */
    public void observe(String host, int statusCode) {
        if (!enabled) {
            return;
        }
        HostState state = hosts.computeIfAbsent(key(host), h -> new HostState());

        if (isPushback(statusCode)) {
            state.pushbacks.incrementAndGet();
            state.consecutiveSuccesses.set(0);
            long current = state.backoffMillis;
            state.backoffMillis = (current == 0)
                    ? INITIAL_BACKOFF_MILLIS
                    : Math.min(MAX_BACKOFF_MILLIS, current * 2);
            return;
        }

        if (state.backoffMillis > 0
                && state.consecutiveSuccesses.incrementAndGet() >= SUCCESSES_TO_RECOVER) {
            // Recover gradually: dropping straight back to zero just re-triggers the
            // limiter on the next burst.
            state.consecutiveSuccesses.set(0);
            state.backoffMillis = state.backoffMillis / 2;
        }
    }

    /**
     * Whether a status means "slow down".
     *
     * <p>429 and 503 are explicit. 403 is included because edge WAFs commonly use it for
     * rate limiting rather than the correct code - and treating it as normal is how a
     * scan ends up talking to a block page for an hour.
     */
    public static boolean isPushback(int statusCode) {
        return statusCode == 429 || statusCode == 503 || statusCode == 403
                || statusCode == 509 || statusCode == 420;
    }

    /** How many times a host has pushed back, for the log and the finding detail. */
    public long pushbackCount(String host) {
        HostState state = hosts.get(key(host));
        return (state == null) ? 0 : state.pushbacks.get();
    }

    /** Hosts currently being throttled. */
    public java.util.List<String> throttledHosts() {
        java.util.List<String> out = new java.util.ArrayList<>();
        hosts.forEach((host, state) -> {
            if (state.backoffMillis > 0) {
                out.add(host + " (" + state.backoffMillis + "ms)");
            }
        });
        return out;
    }

    public void reset() {
        hosts.clear();
    }

    private static String key(String host) {
        return (host == null) ? "" : host.toLowerCase(java.util.Locale.ROOT);
    }
}
