package com.ffffff.miner.task;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;

/**
 * Caps how much of the pool a single host can occupy, and enforces a per-request delay.
 *
 * <p>Without this, one slow host starves everything else: submit 500 site-map items and
 * the pool fills with workers all queued behind the same unresponsive server. Upstream
 * param-miner addressed the same problem by shuffling and round-robining its work list;
 * a per-host permit is the same idea enforced at the point of use, so it also holds for
 * work submitted later.
 *
 * <p>It doubles as basic politeness. Extensions bypass Burp's own throttling entirely and
 * send at full speed, which is easy to turn into an accidental denial of service.
 */
public final class HostFairnessLimiter {

    private final Map<String, Semaphore> permits = new ConcurrentHashMap<>();
    private final AdaptiveRateLimiter adaptive = new AdaptiveRateLimiter();
    private volatile int perHostLimit;
    private volatile int throttleMs;

    public HostFairnessLimiter(int perHostLimit, int throttleMs) {
        this.perHostLimit = Math.max(1, perHostLimit);
        this.throttleMs = Math.max(0, throttleMs);
    }

    public void setPerHostLimit(int limit) {
        this.perHostLimit = Math.max(1, limit);
        // Existing semaphores keep their original size. Resizing them safely mid-flight
        // is not worth the complexity: new hosts pick up the new limit immediately, and
        // permits.clear() would release in-flight guards.
    }

    public void setThrottleMs(int millis) {
        this.throttleMs = Math.max(0, millis);
    }

    public int throttleMs() {
        return throttleMs;
    }

    /** Automatic back-off when a host starts returning 429, 503 or a WAF 403. */
    public AdaptiveRateLimiter adaptive() {
        return adaptive;
    }

    /**
     * Runs {@code work} holding a permit for {@code host}, after the configured throttle.
     *
     * @throws Cancellation.CancelledException if cancelled while waiting
     */
    public <T> T call(String host, Cancellation cancellation, ThrowingSupplier<T> work) throws Exception {
        cancellation.check();
        Semaphore semaphore = permits.computeIfAbsent(
                (host == null) ? "" : host, h -> new Semaphore(perHostLimit, true));

        semaphore.acquire();
        try {
            cancellation.check();
            // The configured throttle plus whatever the host has earned by pushing back.
            long delay = throttleMs + adaptive.delayFor(host);
            if (delay > 0) {
                Thread.sleep(delay);
                cancellation.check();
            }
            return work.get();
        } finally {
            semaphore.release();
        }
    }

    /** Number of hosts currently tracked, for diagnostics. */
    public int trackedHosts() {
        return permits.size();
    }

    /** Drops per-host state. Call only when nothing is in flight. */
    public void reset() {
        permits.clear();
    }

    @FunctionalInterface
    public interface ThrowingSupplier<T> {
        T get() throws Exception;
    }
}
