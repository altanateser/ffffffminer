package com.ffffff.miner.task;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class TaskManagerTest {

    @TempDir
    Path dir;

    private MinerLog.Tagged log() {
        return new MinerLog(null, 200).tagged("test");
    }

    private record Harness(SettingsRegistry settings, CoreSettings keys, TaskManager tasks) {
    }

    private Harness harness() {
        MinerLog.Tagged log = log();
        SettingsRegistry settings = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("s.json")), null, log), log);
        CoreSettings keys = new CoreSettings(settings);
        return new Harness(settings, keys, new TaskManager(settings, keys, log));
    }

    @Test
    @DisplayName("a task runs, reports progress, and completes")
    void runsToCompletion() throws Exception {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            CountDownLatch done = new CountDownLatch(1);
            TaskHandle handle = tasks.submit("test", "example.com", t -> {
                t.setTotal(10);
                for (int i = 0; i < 10; i++) {
                    t.advance();
                    t.countRequest();
                }
                t.countFinding();
                done.countDown();
            });

            assertTrue(done.await(10, TimeUnit.SECONDS));
            waitFor(() -> handle.state().isTerminal());

            assertEquals(TaskState.COMPLETED, handle.state());
            assertEquals(100, handle.percent());
            assertEquals(10, handle.requests());
            assertEquals(1, handle.findings());
        }
    }

    @Test
    @DisplayName("percent is -1 until a total is known")
    void indeterminateProgress() {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            TaskHandle handle = tasks.submit("test", "x", t -> {
            });
            waitFor(() -> handle.state().isTerminal());
            assertEquals(-1, handle.percent(), "no total means indeterminate, not 0%");
        }
    }

    @Test
    @DisplayName("a cancelled task stops at its next checkpoint")
    void cancellationStopsWork() throws Exception {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            CountDownLatch started = new CountDownLatch(1);
            AtomicInteger iterations = new AtomicInteger();

            TaskHandle handle = tasks.submit("long", "x", t -> {
                started.countDown();
                // Exactly the shape real scan loops take: check between units of work.
                while (true) {
                    t.cancellation().check();
                    iterations.incrementAndGet();
                    Thread.sleep(5);
                }
            });

            assertTrue(started.await(10, TimeUnit.SECONDS));
            Thread.sleep(50);
            handle.cancel();
            waitFor(() -> handle.state().isTerminal());

            assertEquals(TaskState.CANCELLED, handle.state());
            int atCancel = iterations.get();
            Thread.sleep(100);
            assertEquals(atCancel, iterations.get(), "work must actually stop, not just be marked");
        }
    }

    @Test
    @DisplayName("a task that throws is recorded as FAILED, not lost")
    void failureIsRecorded() {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            TaskHandle handle = tasks.submit("boom", "x", t -> {
                throw new IllegalStateException("deliberate");
            });
            waitFor(() -> handle.state().isTerminal());

            assertEquals(TaskState.FAILED, handle.state());
            assertEquals("deliberate", handle.error());
        }
    }

    @Test
    @DisplayName("the pool resizes live in both directions - the M4 gate")
    void poolResizesLive() {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            assertEquals(8, tasks.poolSize());

            // Growing and shrinking need opposite core/maximum ordering; getting it
            // backwards throws IllegalArgumentException.
            h.settings().set(h.keys().threadPoolSize, 32);
            assertEquals(32, tasks.poolSize());

            h.settings().set(h.keys().threadPoolSize, 2);
            assertEquals(2, tasks.poolSize());

            h.settings().set(h.keys().threadPoolSize, 16);
            assertEquals(16, tasks.poolSize());
        }
    }

    @Test
    @DisplayName("resizing mid-run does not disturb running work")
    void resizeDuringRun() throws Exception {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            CountDownLatch running = new CountDownLatch(1);
            CountDownLatch release = new CountDownLatch(1);

            TaskHandle handle = tasks.submit("busy", "x", t -> {
                running.countDown();
                release.await(10, TimeUnit.SECONDS);
            });

            assertTrue(running.await(10, TimeUnit.SECONDS));
            h.settings().set(h.keys().threadPoolSize, 24);
            assertEquals(TaskState.RUNNING, handle.state());

            release.countDown();
            waitFor(() -> handle.state().isTerminal());
            assertEquals(TaskState.COMPLETED, handle.state());
        }
    }

    @Test
    @DisplayName("close() cancels everything and returns within the grace window")
    void closeIsBounded() throws Exception {
        Harness h = harness();
        TaskManager tasks = h.tasks();
        CountDownLatch started = new CountDownLatch(1);

        TaskHandle handle = tasks.submit("long", "x", t -> {
            started.countDown();
            while (true) {
                t.cancellation().check();
                Thread.sleep(10);
            }
        });
        assertTrue(started.await(10, TimeUnit.SECONDS));

        // Burp blocks its UI thread on unload, so a slow close presents as Burp hanging.
        long start = System.nanoTime();
        tasks.close();
        long elapsedMs = (System.nanoTime() - start) / 1_000_000;

        assertTrue(elapsedMs < 6_000, "close took " + elapsedMs + "ms");
        assertEquals(TaskState.CANCELLED, handle.state());
    }

    @Test
    @DisplayName("submitting after close does not start work")
    void submitAfterCloseIsRejected() {
        Harness h = harness();
        TaskManager tasks = h.tasks();
        tasks.close();

        AtomicBoolean ran = new AtomicBoolean();
        TaskHandle handle = tasks.submit("late", "x", t -> ran.set(true));

        assertEquals(TaskState.CANCELLED, handle.state());
        assertTrue(!ran.get());
    }

    @Test
    @DisplayName("clearFinished drops terminal tasks and keeps live ones")
    void clearFinished() throws Exception {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            TaskHandle finished = tasks.submit("quick", "x", t -> {
            });
            waitFor(() -> finished.state().isTerminal());

            CountDownLatch release = new CountDownLatch(1);
            TaskHandle running = tasks.submit("slow", "x", t -> release.await(10, TimeUnit.SECONDS));
            waitFor(() -> running.state() == TaskState.RUNNING);

            assertEquals(1, tasks.clearFinished());
            assertEquals(1, tasks.tasks().size());

            release.countDown();
        }
    }

    @Test
    @DisplayName("the host limiter caps concurrency per host and applies the throttle")
    void hostFairness() throws Exception {
        HostFairnessLimiter limiter = new HostFairnessLimiter(2, 0);
        AtomicInteger concurrent = new AtomicInteger();
        AtomicInteger peak = new AtomicInteger();
        CountDownLatch done = new CountDownLatch(8);

        for (int i = 0; i < 8; i++) {
            Thread t = new Thread(() -> {
                try {
                    limiter.call("example.com", Cancellation.none(), () -> {
                        int now = concurrent.incrementAndGet();
                        peak.accumulateAndGet(now, Math::max);
                        Thread.sleep(30);
                        concurrent.decrementAndGet();
                        return null;
                    });
                } catch (Exception e) {
                    throw new RuntimeException(e);
                } finally {
                    done.countDown();
                }
            });
            t.setDaemon(true);
            t.start();
        }

        assertTrue(done.await(20, TimeUnit.SECONDS));
        assertTrue(peak.get() <= 2, "peak concurrency for one host was " + peak.get());
    }

    @Test
    @DisplayName("different hosts do not block each other")
    void differentHostsRunInParallel() throws Exception {
        HostFairnessLimiter limiter = new HostFairnessLimiter(1, 0);
        CountDownLatch bothInside = new CountDownLatch(2);
        CountDownLatch release = new CountDownLatch(1);

        for (String host : new String[]{"a.example.com", "b.example.com"}) {
            Thread t = new Thread(() -> {
                try {
                    limiter.call(host, Cancellation.none(), () -> {
                        bothInside.countDown();
                        release.await(10, TimeUnit.SECONDS);
                        return null;
                    });
                } catch (Exception ignored) {
                    // Test failure surfaces through the latch below.
                }
            });
            t.setDaemon(true);
            t.start();
        }

        // A per-host limit of 1 must not serialise unrelated hosts.
        assertTrue(bothInside.await(5, TimeUnit.SECONDS),
                "one host's permit blocked another host");
        release.countDown();
    }

    @Test
    @DisplayName("the limiter refuses to start work that is already cancelled")
    void limiterHonoursCancellation() {
        HostFairnessLimiter limiter = new HostFairnessLimiter(1, 0);
        Cancellation cancelled = new Cancellation();
        cancelled.cancel();

        AtomicBoolean ran = new AtomicBoolean();
        try {
            limiter.call("example.com", cancelled, () -> {
                ran.set(true);
                return null;
            });
        } catch (Exception e) {
            // expected
        }
        assertTrue(!ran.get());
    }

    @Test
    @DisplayName("task ids are unique")
    void uniqueIds() {
        Harness h = harness();
        try (TaskManager tasks = h.tasks()) {
            TaskHandle a = tasks.submit("a", "x", t -> {
            });
            TaskHandle b = tasks.submit("b", "x", t -> {
            });
            assertNotEquals(a.id(), b.id());
        }
    }

    private static void waitFor(java.util.function.BooleanSupplier condition) {
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(10);
        while (System.nanoTime() < deadline) {
            if (condition.getAsBoolean()) {
                return;
            }
            try {
                Thread.sleep(5);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        throw new AssertionError("condition not met within 10s");
    }
}
