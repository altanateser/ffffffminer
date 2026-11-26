package com.ffffff.miner.task;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/** A submitted task: its identity, live progress, and the handle to cancel it. */
public final class TaskHandle {

    private final int id;
    private final String name;
    private final String target;
    private final Cancellation cancellation = new Cancellation();
    private final Instant createdAt = Instant.now();

    private final AtomicInteger done = new AtomicInteger();
    private final AtomicInteger total = new AtomicInteger();
    private final AtomicLong requests = new AtomicLong();
    private final AtomicInteger findings = new AtomicInteger();

    private volatile TaskState state = TaskState.QUEUED;
    private volatile Instant startedAt;
    private volatile Instant finishedAt;
    private volatile String message = "";
    private volatile String error = "";
    private volatile Future<?> future;

    TaskHandle(int id, String name, String target) {
        this.id = id;
        this.name = name;
        this.target = target;
    }

    public int id() {
        return id;
    }

    public String name() {
        return name;
    }

    public String target() {
        return target;
    }

    public TaskState state() {
        return state;
    }

    public Cancellation cancellation() {
        return cancellation;
    }

    public Instant createdAt() {
        return createdAt;
    }

    public Instant startedAt() {
        return startedAt;
    }

    public Instant finishedAt() {
        return finishedAt;
    }

    public String message() {
        return message;
    }

    public String error() {
        return error;
    }

    public int done() {
        return done.get();
    }

    public int total() {
        return total.get();
    }

    public long requests() {
        return requests.get();
    }

    public int findings() {
        return findings.get();
    }

    /** Elapsed time, live while running and frozen once finished. */
    public Duration elapsed() {
        Instant from = (startedAt == null) ? createdAt : startedAt;
        Instant to = (finishedAt == null) ? Instant.now() : finishedAt;
        return Duration.between(from, to);
    }

    /** 0-100, or -1 when the total is not yet known. */
    public int percent() {
        int t = total.get();
        return (t <= 0) ? -1 : Math.min(100, (int) ((done.get() * 100L) / t));
    }

    // ---- progress reporting, called by the running task ----------------------

    public void setTotal(int value) {
        total.set(value);
    }

    public void advance() {
        done.incrementAndGet();
    }

    public void advance(int by) {
        done.addAndGet(by);
    }

    public void countRequest() {
        requests.incrementAndGet();
    }

    public void countFinding() {
        findings.incrementAndGet();
    }

    public void setMessage(String message) {
        this.message = (message == null) ? "" : message;
    }

    /** Requests cancellation. The task stops at its next checkpoint. */
    public void cancel() {
        cancellation.cancel();
        Future<?> f = future;
        if (f != null) {
            // Only unblocks tasks parked in an interruptible wait; a request already in
            // flight still has to run out its timeout.
            f.cancel(true);
        }
        if (!state.isTerminal()) {
            state = TaskState.CANCELLED;
            finishedAt = Instant.now();
        }
    }

    // ---- state transitions, driven by TaskManager ----------------------------

    void attach(Future<?> future) {
        this.future = future;
    }

    void markRunning() {
        this.state = TaskState.RUNNING;
        this.startedAt = Instant.now();
    }

    void markCompleted() {
        if (!state.isTerminal()) {
            this.state = TaskState.COMPLETED;
            this.finishedAt = Instant.now();
        }
    }

    void markCancelled() {
        if (!state.isTerminal()) {
            this.state = TaskState.CANCELLED;
            this.finishedAt = Instant.now();
        }
    }

    void markFailed(Throwable t) {
        if (!state.isTerminal()) {
            this.state = TaskState.FAILED;
            this.finishedAt = Instant.now();
            this.error = (t.getMessage() == null) ? t.getClass().getSimpleName() : t.getMessage();
        }
    }

    @Override
    public String toString() {
        return "#" + id + " " + name + " [" + state + "]";
    }
}
