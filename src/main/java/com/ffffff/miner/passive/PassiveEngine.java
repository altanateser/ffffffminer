package com.ffffff.miner.passive;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ToolType;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.Branding;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.AnalyzerRunner;
import com.ffffff.miner.js.JsSettings;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Analyses traffic as you browse.
 *
 * <p>Burp Community has no passive scanner, so this is the replacement, and it is the
 * single largest capability gap this extension closes. It hooks
 * {@code api.http().registerHttpHandler}, which is not Professional-gated, and runs the
 * same analysers the menu-driven scans use, so both paths behave identically.
 *
 * <p>The engine is built to be invisible when it is working: analysis never happens on
 * Burp's own threads, the queue is bounded so heavy browsing degrades visibly rather than
 * growing the heap, and identical response bodies are analysed once no matter how many
 * times they are re-served.
 */
public final class PassiveEngine implements AutoCloseable {

    private final MontoyaApi api;
    private final AnalyzerRunner runner;
    private final JsSettings jsSettings;
    private final PassiveSettings settings;
    private final SettingsRegistry registry;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    private final ThreadPoolExecutor workers;
    private final ArrayBlockingQueue<Runnable> queue;
    private final ResponseDedupCache dedup;
    private final Cancellation cancellation = new Cancellation();
    private final AtomicBoolean closed = new AtomicBoolean();

    private final AtomicLong seen = new AtomicLong();
    private final AtomicLong analysed = new AtomicLong();
    private final AtomicLong skipped = new AtomicLong();
    private final AtomicLong dropped = new AtomicLong();

    public PassiveEngine(MontoyaApi api, AnalyzerRunner runner, JsSettings jsSettings,
                         PassiveSettings settings, SettingsRegistry registry,
                         FindingSink sink, MinerLog.Tagged log) {
        this.api = api;
        this.runner = runner;
        this.jsSettings = jsSettings;
        this.settings = settings;
        this.registry = registry;
        this.sink = sink;
        this.log = log;

        this.dedup = new ResponseDedupCache(registry.get(settings.dedupCacheSize));
        int threads = registry.get(settings.workerThreads);
        this.queue = new ArrayBlockingQueue<>(registry.get(settings.queueCapacity));
        this.workers = new ThreadPoolExecutor(threads, threads, 30, TimeUnit.SECONDS, queue,
                r -> {
                    Thread t = new Thread(r, Branding.THREAD_PREFIX + "passive");
                    t.setDaemon(true);
                    // Below normal: browsing must always feel more important than analysis.
                    t.setPriority(Thread.NORM_PRIORITY - 1);
                    return t;
                },
                // When the queue is full, drop the oldest rather than blocking Burp's
                // thread or growing without bound.
                (rejected, executor) -> {
                    executor.getQueue().poll();
                    dropped.incrementAndGet();
                    executor.getQueue().offer(rejected);
                });
        this.workers.allowCoreThreadTimeOut(true);
    }

    /** Registers the traffic hook. */
    public void install() {
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
                return RequestToBeSentAction.continueWith(request);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
                try {
                    intake(response);
                } catch (Throwable t) {
                    // Never let analysis break the proxy. A dropped finding is recoverable;
                    // a broken response is not.
                    log.warn("passive intake failed", t);
                }
                return ResponseReceivedAction.continueWith(response);
            }
        });
        log.info("passive analysis engine installed");
    }

    /**
     * Decides whether a response is worth queueing. Runs on Burp's thread, so it does
     * only cheap checks - scope, tool, size, content kind - and nothing that allocates
     * heavily.
     */
    private void intake(HttpResponseReceived response) {
        if (closed.get() || !registry.get(settings.enabled)) {
            return;
        }
        seen.incrementAndGet();

        ToolType tool = response.toolSource().toolType();
        // The one exclusion that is not configurable. Analysing our own registry lookups
        // and source-map fetches would make the engine feed itself indefinitely, which
        // presents as a memory leak rather than as a loop.
        if (tool == ToolType.EXTENSIONS) {
            return;
        }
        if (registry.get(settings.includeProxyOnly) && tool != ToolType.PROXY) {
            skipped.incrementAndGet();
            return;
        }

        String url;
        try {
            url = response.initiatingRequest().url();
        } catch (RuntimeException e) {
            return;
        }

        PassiveSettings.ScopeMode mode = scopeMode();
        if (mode == PassiveSettings.ScopeMode.NONE) {
            return;
        }
        if (mode == PassiveSettings.ScopeMode.SUITE_SCOPE && !api.scope().isInScope(url)) {
            skipped.incrementAndGet();
            return;
        }

        byte[] body;
        try {
            body = response.body().getBytes();
        } catch (RuntimeException e) {
            return;
        }
        if (body.length < registry.get(settings.minBodyBytes)) {
            skipped.incrementAndGet();
            return;
        }

        ContentClassifier.Kind kind = ContentClassifier.classify(url, response);
        List<Analyzer> applicable = applicableTo(kind);
        if (applicable.isEmpty()) {
            skipped.incrementAndGet();
            return;
        }

        // Hashing costs a pass over the body, but it is far cheaper than running a dozen
        // analysers over a bundle that has already been analysed.
        if (!dedup.markIfNew(body)) {
            skipped.incrementAndGet();
            return;
        }

        HttpRequestResponse exchange =
                HttpRequestResponse.httpRequestResponse(response.initiatingRequest(), response);
        submit(exchange, kind, applicable);
    }

    private void submit(HttpRequestResponse exchange, ContentClassifier.Kind kind,
                        List<Analyzer> applicable) {
        try {
            workers.execute(() -> analyse(exchange, kind, applicable));
        } catch (RuntimeException e) {
            dropped.incrementAndGet();
        }
    }

    private void analyse(HttpRequestResponse exchange, ContentClassifier.Kind kind,
                         List<Analyzer> applicable) {
        if (closed.get()) {
            return;
        }
        try {
            ScanTarget target = ScanTarget.of(exchange);
            int maxBody = registry.get(jsSettings.maxBodyBytes);
            ScanBody body = ScanBody.fromResponse(exchange, maxBody);
            if (body.isEmpty()) {
                return;
            }

            AnalysisContext context = new AnalysisContext(
                    target, body, kind, sink, registry.snapshot(), cancellation, log);

            for (Analyzer analyzer : applicable) {
                if (closed.get()) {
                    return;
                }
                try {
                    analyzer.analyze(context);
                } catch (Cancellation.CancelledException e) {
                    return;
                } catch (Exception e) {
                    log.warn(analyzer.id() + " failed on " + target.url(), e);
                }
            }
            analysed.incrementAndGet();
        } catch (Throwable t) {
            log.warn("passive analysis failed", t);
        }
    }

    /**
     * Analysers that accept this content kind and do not send requests.
     *
     * <p>Network-using analysers are excluded from the passive path entirely. Silently
     * emitting traffic to npm, PyPI and a dozen other third parties because someone
     * browsed a page is not acceptable behaviour for a proxy extension - those stay
     * on-demand.
     */
    private List<Analyzer> applicableTo(ContentClassifier.Kind kind) {
        List<Analyzer> out = new ArrayList<>(4);
        for (Analyzer analyzer : runner.analyzers()) {
            if (analyzer.sendsRequests()) {
                continue;
            }
            for (ContentClassifier.Kind accepted : analyzer.accepts()) {
                if (accepted == kind) {
                    out.add(analyzer);
                    break;
                }
            }
        }
        return out;
    }

    private PassiveSettings.ScopeMode scopeMode() {
        try {
            return PassiveSettings.ScopeMode.valueOf(registry.get(settings.scopeMode));
        } catch (IllegalArgumentException e) {
            return PassiveSettings.ScopeMode.SUITE_SCOPE;
        }
    }

    /** Live counters for the status bar and the log. */
    public Stats stats() {
        return new Stats(seen.get(), analysed.get(), skipped.get(), dropped.get(),
                queue.size(), dedup.hits(), dedup.size());
    }

    /**
     * @param dropped responses discarded because the queue was full; surfaced rather than
     *                hidden, since a silent drop looks like a clean result
     */
    public record Stats(long seen, long analysed, long skipped, long dropped,
                        int queued, long dedupHits, int cacheSize) {

        public String summary() {
            return analysed + " analysed, " + skipped + " skipped, " + dedupHits
                    + " already seen, " + queued + " queued"
                    + (dropped > 0 ? ", " + dropped + " DROPPED (queue full)" : "");
        }
    }

    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        cancellation.cancel();
        workers.shutdownNow();
        try {
            if (!workers.awaitTermination(3, TimeUnit.SECONDS)) {
                log.debug("passive workers did not stop within the grace period");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        log.info("passive engine stopped: " + stats().summary());
    }
}
