package com.ffffff.spidey.live;

import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.rules.AnalysisResult;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.Predicate;
import java.util.function.Supplier;

/**
 * Re-analyses as the tester browses.
 *
 * <p>The proxy thread calls {@link #offer} and returns immediately: it filters, adds to the
 * corpus, and marks the session dirty. It never analyses and never blocks, because a slow proxy
 * handler slows every page the tester loads. A single worker then re-runs the whole analysis
 * once traffic has been quiet for a moment - or at least every few seconds during continuous
 * browsing, so a long session still updates.
 *
 * <p>Full re-analysis rather than incremental, because it is cheap: measured at 72 ms for fifty
 * thousand exchanges. Incremental bookkeeping would buy nothing a tester could notice and would
 * be the most likely place for the live view to quietly disagree with "Analyze history".
 */
public final class LiveSession implements AutoCloseable {

    /** Wait for this much quiet before re-analysing, so a page load becomes one update. */
    public static final Duration DEFAULT_QUIET = Duration.ofMillis(1500);

    /** ...but never longer than this while traffic keeps arriving. */
    public static final Duration DEFAULT_MAX_DELAY = Duration.ofSeconds(5);

    private static final long TICK_MILLIS = 200;

    private final Supplier<LiveCorpus> corpus;
    private final Function<List<HttpExchange>, AnalysisResult> analyze;
    private final Consumer<LiveUpdate> sink;
    private final Consumer<Throwable> onError;
    private final Predicate<HttpExchange> accept;
    private final long quietNanos;
    private final long maxDelayNanos;
    private final ScheduledExecutorService worker;

    private final AtomicBoolean dirty = new AtomicBoolean();
    private final AtomicBoolean forced = new AtomicBoolean();
    private final AtomicLong lastOfferAt = new AtomicLong();
    private final AtomicLong firstDirtyAt = new AtomicLong();
    private final AtomicLong accepted = new AtomicLong();
    private final AtomicLong ignored = new AtomicLong();
    private final AtomicLong updates = new AtomicLong();

    /** Only touched on the worker thread. */
    private AnalysisResult previous;
    /** The ignored count last reported; only touched on the worker thread. */
    private long reportedIgnored;
    private volatile java.util.function.LongConsumer ignoredSink = count -> {
    };

    public LiveSession(Supplier<LiveCorpus> corpus,
                       Function<List<HttpExchange>, AnalysisResult> analyze,
                       Predicate<HttpExchange> accept,
                       Consumer<LiveUpdate> sink,
                       Consumer<Throwable> onError,
                       AnalysisResult baseline,
                       Duration quiet,
                       Duration maxDelay) {
        this.corpus = corpus;
        this.analyze = analyze;
        this.accept = accept;
        this.sink = sink;
        this.onError = onError;
        this.previous = baseline;
        this.quietNanos = quiet.toNanos();
        this.maxDelayNanos = maxDelay.toNanos();
        this.worker = Executors.newSingleThreadScheduledExecutor(runnable -> {
            Thread thread = new Thread(runnable, "spidey-live");
            thread.setDaemon(true);
            return thread;
        });
    }

    public void start() {
        worker.scheduleWithFixedDelay(this::tick, TICK_MILLIS, TICK_MILLIS, TimeUnit.MILLISECONDS);
    }

    /**
     * Called on the proxy thread for every response. Cheap, non-blocking, and never throws -
     * an exception here would surface in the tester's browser as a broken page.
     *
     * @return true if the exchange was taken into the corpus
     */
    public boolean offer(HttpExchange exchange) {
        try {
            if (!accept.test(exchange)) {
                ignored.incrementAndGet();
                return false;
            }
            if (!corpus.get().offer(exchange)) {
                return false;
            }
            accepted.incrementAndGet();
            long now = System.nanoTime();
            lastOfferAt.set(now);
            if (dirty.compareAndSet(false, true)) {
                firstDirtyAt.set(now);
            }
            return true;
        } catch (Throwable t) {
            safeError(t);
            return false;
        }
    }

    /**
     * Told the running total of filtered-out exchanges whenever it changes, from the worker
     * thread at most once a tick. Reporting from the tick rather than from {@link #offer}
     * keeps the proxy thread free and means a burst ends with the true total, not a stale one.
     */
    public void onIgnored(java.util.function.LongConsumer sink) {
        this.ignoredSink = sink == null ? count -> {
        } : sink;
    }

    /** Re-analyse at the next tick regardless of debounce, e.g. after probe results arrive. */
    public void requestUpdate() {
        forced.set(true);
    }

    /** Makes later "new surface" reports relative to this result. */
    public void resetBaseline(AnalysisResult baseline) {
        worker.execute(() -> previous = baseline);
    }

    private void tick() {
        try {
            long ignoredNow = ignored.get();
            if (ignoredNow != reportedIgnored) {
                reportedIgnored = ignoredNow;
                ignoredSink.accept(ignoredNow);
            }
            long now = System.nanoTime();
            boolean due = dirty.get()
                    && (now - lastOfferAt.get() >= quietNanos || now - firstDirtyAt.get() >= maxDelayNanos);
            if (!due && !forced.getAndSet(false)) {
                return;
            }
            dirty.set(false);
            long started = System.nanoTime();
            LiveCorpus current = corpus.get();
            AnalysisResult result = analyze.apply(current.snapshot());
            LiveUpdate update = new LiveUpdate(result, LiveUpdate.newSurfaces(previous, result),
                    current.size(), (System.nanoTime() - started) / 1_000_000);
            previous = result;
            updates.incrementAndGet();
            sink.accept(update);
        } catch (Throwable t) {
            // Never let one bad analysis kill the scheduler: a dead live session looks exactly
            // like a quiet one, and the tester would keep browsing under a stale checklist.
            safeError(t);
        }
    }

    private void safeError(Throwable t) {
        try {
            onError.accept(t);
        } catch (Throwable ignoredToo) {
            // Nothing left to report to.
        }
    }

    public long accepted() {
        return accepted.get();
    }

    public long ignored() {
        return ignored.get();
    }

    public long updates() {
        return updates.get();
    }

    @Override
    public void close() {
        worker.shutdownNow();
    }
}
