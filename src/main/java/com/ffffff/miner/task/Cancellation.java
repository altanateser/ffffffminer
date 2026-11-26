package com.ffffff.miner.task;

import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Cooperative cancellation token, checked by long-running work.
 *
 * <p>Interrupts alone are not enough here. Burp's {@code sendRequest} is a blocking,
 * non-interruptible call, and RE2 matching does not observe the interrupt flag either -
 * so {@code shutdownNow()} cannot actually stop a worker mid-request or mid-match. Every
 * loop therefore has to check a flag between units of work, and every request has to
 * carry a timeout.
 */
public final class Cancellation {

    /** Thrown by {@link #check()} to unwind a cancelled task. */
    public static final class CancelledException extends RuntimeException {
        CancelledException() {
            super("task cancelled", null, false, false);
        }
    }

    private final AtomicBoolean cancelled = new AtomicBoolean(false);

    public void cancel() {
        cancelled.set(true);
    }

    public boolean isCancelled() {
        return cancelled.get() || Thread.currentThread().isInterrupted();
    }

    /** Throws if cancelled. Call between units of work, never inside a tight inner loop. */
    public void check() {
        if (isCancelled()) {
            throw new CancelledException();
        }
    }

    /** A token that is never cancelled, for tests and one-shot work. */
    public static Cancellation none() {
        return new Cancellation();
    }
}
