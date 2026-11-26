package com.ffffff.miner.passive;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResponseDedupCacheTest {

    private static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("identical bodies are analysed once")
    void identicalBodiesDeduplicate() {
        // The reason always-on analysis is affordable: a SPA re-serves the same bundle on
        // every navigation.
        ResponseDedupCache cache = new ResponseDedupCache(100);
        assertTrue(cache.markIfNew(bytes("var app = 1;")));
        assertFalse(cache.markIfNew(bytes("var app = 1;")));
        assertFalse(cache.markIfNew(bytes("var app = 1;")));
        assertEquals(2, cache.hits());
        assertEquals(1, cache.misses());
    }

    @Test
    @DisplayName("a changed body is analysed again")
    void changedBodyIsNew() {
        ResponseDedupCache cache = new ResponseDedupCache(100);
        assertTrue(cache.markIfNew(bytes("version 1")));
        assertTrue(cache.markIfNew(bytes("version 2")));
        assertEquals(2, cache.size());
    }

    @Test
    @DisplayName("keying on content, not URL, means a cachebusted URL still deduplicates")
    void keyedOnContentNotUrl() {
        // app.js?v=1 and app.js?v=2 serve the same bytes; hashing the body catches that
        // where hashing the URL would not.
        ResponseDedupCache cache = new ResponseDedupCache(100);
        byte[] body = bytes("the same bundle regardless of the query string");
        assertTrue(cache.markIfNew(body));
        assertFalse(cache.markIfNew(body.clone()));
    }

    @Test
    @DisplayName("the cache is bounded and evicts least-recently-used entries")
    void boundedWithLruEviction() {
        // An unbounded cache in a long proxy session is a memory leak that looks like one
        // of ours.
        ResponseDedupCache cache = new ResponseDedupCache(16);
        for (int i = 0; i < 200; i++) {
            cache.markIfNew(bytes("body " + i));
        }
        assertTrue(cache.size() <= 16, "cache grew to " + cache.size());

        // The most recent entry must still be remembered.
        assertFalse(cache.markIfNew(bytes("body 199")));
    }

    @Test
    @DisplayName("hashing is content-sensitive down to a single byte")
    void hashIsSensitive() {
        assertNotEquals(ResponseDedupCache.hash(bytes("aaaa")), ResponseDedupCache.hash(bytes("aaab")));
        assertEquals(ResponseDedupCache.hash(bytes("same")), ResponseDedupCache.hash(bytes("same")));
        assertNotEquals(ResponseDedupCache.hash(new byte[0]), ResponseDedupCache.hash(bytes("x")));
    }

    @Test
    @DisplayName("an empty body is handled")
    void emptyBody() {
        ResponseDedupCache cache = new ResponseDedupCache(10);
        assertTrue(cache.markIfNew(new byte[0]));
        assertFalse(cache.markIfNew(new byte[0]));
    }

    @Test
    @DisplayName("clearing resets counters and contents")
    void clearResets() {
        ResponseDedupCache cache = new ResponseDedupCache(10);
        cache.markIfNew(bytes("x"));
        cache.markIfNew(bytes("x"));
        cache.clear();
        assertEquals(0, cache.size());
        assertEquals(0, cache.hits());
        assertTrue(cache.markIfNew(bytes("x")), "after clearing, everything is new again");
    }

    @Test
    @DisplayName("concurrent access stays consistent")
    void threadSafe() throws Exception {
        ResponseDedupCache cache = new ResponseDedupCache(10_000);
        int threads = 8;
        int perThread = 500;
        java.util.concurrent.CountDownLatch done = new java.util.concurrent.CountDownLatch(threads);
        java.util.concurrent.atomic.AtomicInteger newCount = new java.util.concurrent.atomic.AtomicInteger();

        for (int t = 0; t < threads; t++) {
            Thread thread = new Thread(() -> {
                // Every thread submits the same set, so exactly perThread should be new.
                for (int i = 0; i < perThread; i++) {
                    if (cache.markIfNew(bytes("shared body " + i))) {
                        newCount.incrementAndGet();
                    }
                }
                done.countDown();
            });
            thread.setDaemon(true);
            thread.start();
        }
        assertTrue(done.await(30, java.util.concurrent.TimeUnit.SECONDS));
        assertEquals(perThread, newCount.get(),
                "each distinct body must be reported new exactly once across all threads");
    }
}
