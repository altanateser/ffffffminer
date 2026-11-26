package com.ffffff.miner.logging;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MinerLogTest {

    @Test
    @DisplayName("entries below the threshold are discarded")
    void thresholdFilters() {
        MinerLog log = new MinerLog(null, 100);
        log.setThreshold(LogLevel.WARN);
        MinerLog.Tagged t = log.tagged("test");

        t.debug("dropped");
        t.info("dropped");
        t.warn("kept");
        t.error("kept");

        assertEquals(2, log.buffer().size());
    }

    @Test
    @DisplayName("the ring buffer is bounded and drops oldest first")
    void ringBufferIsBounded() {
        // Unbounded log retention during an auto-mine run is a memory leak that looks
        // like one of ours, so the bound is load-bearing.
        MinerLog log = new MinerLog(null, 10);
        log.setThreshold(LogLevel.TRACE);
        MinerLog.Tagged t = log.tagged("test");

        for (int i = 0; i < 1000; i++) {
            t.info("line " + i);
        }

        assertEquals(10, log.buffer().size());
        assertEquals(990, log.buffer().droppedCount());

        List<LogEntry> snapshot = log.buffer().snapshot();
        assertEquals("line 990", snapshot.get(0).message(), "oldest surviving entry");
        assertEquals("line 999", snapshot.get(9).message(), "newest entry");
    }

    @Test
    @DisplayName("absorbs a 10,000-line burst from many threads - the M2 gate")
    void handlesBurstFromManyThreads() throws Exception {
        MinerLog log = new MinerLog(null, 20_000);
        log.setThreshold(LogLevel.TRACE);

        AtomicInteger delivered = new AtomicInteger();
        log.addListener(entry -> delivered.incrementAndGet());

        int threads = 8;
        int perThread = 1250;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch done = new CountDownLatch(threads);
        try {
            for (int i = 0; i < threads; i++) {
                int id = i;
                pool.submit(() -> {
                    MinerLog.Tagged t = log.tagged("burst." + id);
                    for (int j = 0; j < perThread; j++) {
                        t.info("entry " + j);
                    }
                    done.countDown();
                });
            }
            assertTrue(done.await(30, TimeUnit.SECONDS), "burst did not complete");
        } finally {
            pool.shutdownNow();
        }

        assertEquals(threads * perThread, delivered.get(), "every entry must reach listeners");
        assertEquals(threads * perThread, log.buffer().size());

        // Sequence numbers must be unique across threads, or the UI's incremental
        // rendering would skip or repeat rows.
        long distinct = log.buffer().snapshot().stream().map(LogEntry::sequence).distinct().count();
        assertEquals(threads * perThread, distinct);
    }

    @Test
    @DisplayName("a throwing listener does not break logging")
    void listenerFailureIsContained() {
        MinerLog log = new MinerLog(null, 100);
        log.addListener(entry -> {
            throw new IllegalStateException("boom");
        });
        AtomicInteger good = new AtomicInteger();
        log.addListener(entry -> good.incrementAndGet());

        log.tagged("test").info("still works");

        assertEquals(1, good.get());
        assertEquals(1, log.buffer().size());
    }

    @Test
    @DisplayName("tags nest hierarchically for prefix filtering")
    void childTags() {
        MinerLog log = new MinerLog(null, 100);
        assertEquals("js.secrets", log.tagged("js").child("secrets").tag());
    }

    @Test
    @DisplayName("since() returns only entries newer than a sequence")
    void incrementalReads() {
        MinerLog log = new MinerLog(null, 100);
        MinerLog.Tagged t = log.tagged("test");
        t.info("a");
        t.info("b");
        long afterFirst = log.buffer().snapshot().get(0).sequence();
        t.info("c");

        List<LogEntry> newer = log.buffer().since(afterFirst);
        assertEquals(List.of("b", "c"), newer.stream().map(LogEntry::message).toList());
    }
}
