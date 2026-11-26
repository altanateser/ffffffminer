package com.ffffff.miner.passive;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Remembers which response bodies have already been analysed.
 *
 * <p>The single most important thing for making always-on analysis affordable. A SPA
 * re-serves the same 3&nbsp;MB bundle on every navigation; without this, browsing ten
 * pages means analysing it ten times. Keyed on a hash of the <em>body</em> rather than
 * the URL, so a cachebusted URL still hits, and a genuinely changed file still gets
 * re-analysed.
 *
 * <p>Bounded, with LRU eviction: an unbounded cache in a long proxy session is a memory
 * leak that looks like one of ours.
 */
public final class ResponseDedupCache {

    private final Map<Long, Boolean> seen;
    private long hits;
    private long misses;

    public ResponseDedupCache(int capacity) {
        int max = Math.max(16, capacity);
        this.seen = new LinkedHashMap<>(Math.min(max, 1024), 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<Long, Boolean> eldest) {
                return size() > max;
            }
        };
    }

    /**
     * Records a body and reports whether it is new.
     *
     * @return true if this content has not been analysed before
     */
    public synchronized boolean markIfNew(byte[] body) {
        long key = hash(body);
        boolean isNew = seen.put(key, Boolean.TRUE) == null;
        if (isNew) {
            misses++;
        } else {
            hits++;
        }
        return isNew;
    }

    public synchronized long hits() {
        return hits;
    }

    public synchronized long misses() {
        return misses;
    }

    public synchronized int size() {
        return seen.size();
    }

    public synchronized void clear() {
        seen.clear();
        hits = 0;
        misses = 0;
    }

    /**
     * First 8 bytes of SHA-256, as a long.
     *
     * <p>A cryptographic digest rather than {@code Arrays.hashCode} because a collision
     * means silently never analysing a file. 64 bits keeps collisions negligible at any
     * realistic cache size while costing 8 bytes per entry instead of 32.
     */
    static long hash(byte[] body) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(body);
            long value = 0;
            for (int i = 0; i < 8; i++) {
                value = (value << 8) | (digest[i] & 0xffL);
            }
            return value;
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JDK spec", e);
        }
    }
}
