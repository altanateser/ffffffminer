package com.ffffff.miner.task;

import com.ffffff.miner.Branding;
import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.logging.MinerLog;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadFactory;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Owns the scan thread pool and the registry of running tasks.
 *
 * <p>Community has no Burp task engine to lean on - {@code api.http().createRequestEngine}
 * is Professional-only - so this is the whole scheduler. That is not purely a downside:
 * we are not sharing Burp's budget, so pool size, per-host fairness and throttling are
 * entirely ours to set.
 *
 * <p>The pool resizes live when {@code fm.exec.thread-pool-size} changes, without a
 * restart, which upstream param-miner also supported and is genuinely useful mid-scan.
 */
public final class TaskManager implements AutoCloseable {

    /** Notified when a task is created or changes state. */
    @FunctionalInterface
    public interface Listener {
        void onTaskChanged(TaskHandle task);
    }

    /** The body of a task. Receives its own handle for progress and cancellation. */
    @FunctionalInterface
    public interface Work {
        void run(TaskHandle handle) throws Exception;
    }

    private static final int SHUTDOWN_GRACE_SECONDS = 5;

    private final ThreadPoolExecutor pool;
    private final HostFairnessLimiter limiter;
    private final MinerLog.Tagged log;
    private final AtomicInteger nextId = new AtomicInteger(1);
    private final List<TaskHandle> tasks = new CopyOnWriteArrayList<>();
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();
    private volatile boolean closed;

    public TaskManager(SettingsRegistry settings, CoreSettings keys, MinerLog.Tagged log) {
        this.log = log;

        int size = settings.get(keys.threadPoolSize);
        ThreadFactory factory = new ThreadFactory() {
            private final AtomicInteger counter = new AtomicInteger(1);

            @Override
            public Thread newThread(Runnable r) {
                Thread t = new Thread(r, Branding.THREAD_PREFIX + "scan-" + counter.getAndIncrement());
                // Daemon, so a stuck worker can never keep the JVM (or Burp) alive.
                t.setDaemon(true);
                return t;
            }
        };
        this.pool = new ThreadPoolExecutor(size, size, 60L, TimeUnit.SECONDS,
                new LinkedBlockingQueue<>(), factory);
        this.pool.allowCoreThreadTimeOut(true);

        this.limiter = new HostFairnessLimiter(
                Math.max(1, size / 2), settings.get(keys.perThreadThrottleMs));

        settings.addListener("fm.exec.", (key, oldValue, newValue) -> {
            if (key.equals(keys.threadPoolSize.key()) && newValue instanceof Integer n) {
                resize(n);
            } else if (key.equals(keys.perThreadThrottleMs.key()) && newValue instanceof Integer n) {
                limiter.setThrottleMs(n);
                log.debug("per-thread throttle is now " + n + "ms");
            }
        });
    }

    /**
     * Resizes the pool in place.
     *
     * <p>Order matters and is asymmetric: growing requires raising the maximum before the
     * core, shrinking requires lowering the core before the maximum. Doing it the other
     * way round throws {@code IllegalArgumentException} because the executor briefly sees
     * core greater than maximum.
     */
    public void resize(int size) {
        int n = Math.max(1, size);
        if (n >= pool.getCorePoolSize()) {
            pool.setMaximumPoolSize(n);
            pool.setCorePoolSize(n);
        } else {
            pool.setCorePoolSize(n);
            pool.setMaximumPoolSize(n);
        }
        limiter.setPerHostLimit(Math.max(1, n / 2));
        log.info("thread pool resized to " + n);
    }

    public TaskHandle submit(String name, String target, Work work) {
        TaskHandle handle = new TaskHandle(nextId.getAndIncrement(), name, target);
        tasks.add(handle);
        notifyListeners(handle);

        if (closed) {
            handle.markCancelled();
            notifyListeners(handle);
            return handle;
        }

        try {
            handle.attach(pool.submit(() -> {
                handle.markRunning();
                notifyListeners(handle);
                try {
                    work.run(handle);
                    handle.markCompleted();
                } catch (Cancellation.CancelledException e) {
                    handle.markCancelled();
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    handle.markCancelled();
                } catch (Throwable t) {
                    handle.markFailed(t);
                    log.error("task " + handle + " failed", t);
                } finally {
                    notifyListeners(handle);
                }
            }));
        } catch (RejectedExecutionException e) {
            handle.markCancelled();
            notifyListeners(handle);
        }
        return handle;
    }

    public HostFairnessLimiter limiter() {
        return limiter;
    }

    public List<TaskHandle> tasks() {
        return new ArrayList<>(tasks);
    }

    public long activeCount() {
        return tasks.stream().filter(t -> t.state() == TaskState.RUNNING).count();
    }

    public long queuedCount() {
        return tasks.stream().filter(t -> t.state() == TaskState.QUEUED).count();
    }

    public int poolSize() {
        return pool.getCorePoolSize();
    }

    public void cancelAll() {
        for (TaskHandle t : tasks) {
            if (!t.state().isTerminal()) {
                t.cancel();
                notifyListeners(t);
            }
        }
    }

    /** Drops finished tasks from the list, so the Tasks tab does not grow forever. */
    public int clearFinished() {
        List<TaskHandle> finished = tasks.stream().filter(t -> t.state().isTerminal()).toList();
        tasks.removeAll(finished);
        return finished.size();
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    private void notifyListeners(TaskHandle handle) {
        for (Listener l : listeners) {
            try {
                l.onTaskChanged(handle);
            } catch (RuntimeException e) {
                log.warn("a task listener threw", e);
            }
        }
    }

    /**
     * Cancels everything and shuts the pool down.
     *
     * <p>Bounded wait: Burp blocks its UI thread during extension unload, so this cannot
     * take longer than a few seconds even if a request is still in flight. Workers are
     * daemon threads, so anything that outlives the wait cannot keep Burp running.
     */
    @Override
    public void close() {
        if (closed) {
            return;
        }
        closed = true;
        cancelAll();
        pool.shutdown();
        try {
            if (!pool.awaitTermination(SHUTDOWN_GRACE_SECONDS, TimeUnit.SECONDS)) {
                int dropped = pool.shutdownNow().size();
                log.warn("shut down with " + dropped + " task(s) still queued; "
                        + "in-flight requests will finish on their own timeout");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            pool.shutdownNow();
        }
    }
}
