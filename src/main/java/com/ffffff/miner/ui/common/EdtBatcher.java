package com.ffffff.miner.ui.common;

import javax.swing.SwingUtilities;
import javax.swing.Timer;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Coalesces high-rate events from worker threads into periodic batches on the EDT.
 *
 * <p>Findings and log lines arrive from many threads at once. One
 * {@code invokeLater} per event would flood the event queue and freeze the UI long
 * before the scan finished. This buffers arrivals and flushes them on a Swing timer, so
 * cost scales with time rather than with event count.
 *
 * <p>The buffer is bounded: past {@code maxPending} the oldest entries are dropped and
 * counted, because an unbounded buffer during a burst is just a slower freeze.
 *
 * @param <T> the event type
 */
public final class EdtBatcher<T> {

    private final List<T> pending = new ArrayList<>();
    private final Consumer<List<T>> flush;
    private final int maxPending;
    private final Timer timer;
    private long dropped;

    public EdtBatcher(int intervalMs, int maxPending, Consumer<List<T>> flush) {
        this.flush = flush;
        this.maxPending = maxPending;
        this.timer = new Timer(intervalMs, e -> drain());
        this.timer.setRepeats(true);
        this.timer.setCoalesce(true);
    }

    /** Safe to call from any thread. */
    public void add(T item) {
        synchronized (pending) {
            if (pending.size() >= maxPending) {
                pending.remove(0);
                dropped++;
            }
            pending.add(item);
        }
        ensureRunning();
    }

    public long droppedCount() {
        synchronized (pending) {
            return dropped;
        }
    }

    public void stop() {
        timer.stop();
    }

    private void ensureRunning() {
        if (timer.isRunning()) {
            return;
        }
        // Timer.start() must happen on the EDT.
        if (SwingUtilities.isEventDispatchThread()) {
            timer.start();
        } else {
            SwingUtilities.invokeLater(timer::start);
        }
    }

    private void drain() {
        List<T> batch;
        synchronized (pending) {
            if (pending.isEmpty()) {
                timer.stop();
                return;
            }
            batch = new ArrayList<>(pending);
            pending.clear();
        }
        flush.accept(batch);
    }
}
