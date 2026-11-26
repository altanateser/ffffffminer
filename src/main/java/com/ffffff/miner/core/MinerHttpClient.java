package com.ffffff.miner.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.miner.task.HostFairnessLimiter;

import java.net.URI;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * The single place the extension sends HTTP.
 *
 * <p>Everything goes through Burp's own stack rather than a raw socket, so upstream proxy
 * configuration, TLS settings and session handling all apply, and every request the
 * extension makes shows up in Burp's history where the user can audit it. Upstream
 * js-miner did the same and it was the right call.
 *
 * <p>Three things are enforced here rather than left to callers:
 *
 * <ul>
 *   <li><b>A response timeout, always.</b> {@code sendRequest} blocks and is not
 *       interruptible, so without one an unresponsive host hangs extension unload.
 *   <li><b>Per-host fairness and throttling</b>, via {@link HostFairnessLimiter}.
 *   <li><b>A request budget per scan</b>, so a runaway analyser cannot emit unbounded
 *       traffic at someone else's infrastructure.
 * </ul>
 */
public final class MinerHttpClient {

    /** Thrown when a scan exhausts its request allowance. */
    public static final class BudgetExhaustedException extends RuntimeException {
        public BudgetExhaustedException(String message) {
            super(message, null, false, false);
        }
    }

    /** A per-scan allowance. Not shared between scans. */
    public static final class Budget {
        private final AtomicLong remaining;
        private final long total;

        public Budget(long total) {
            this.total = total;
            this.remaining = new AtomicLong(total);
        }

        public static Budget unlimited() {
            return new Budget(Long.MAX_VALUE);
        }

        boolean tryConsume() {
            return remaining.getAndDecrement() > 0;
        }

        public long used() {
            return total - Math.max(0, remaining.get());
        }

        public long total() {
            return total;
        }
    }

    private final MontoyaApi api;
    private final HostFairnessLimiter limiter;
    private final MinerLog.Tagged log;
    private final AtomicLong sent = new AtomicLong();

    public MinerHttpClient(MontoyaApi api, HostFairnessLimiter limiter, MinerLog.Tagged log) {
        this.api = api;
        this.limiter = limiter;
        this.log = log;
    }

    public long totalSent() {
        return sent.get();
    }

    /**
     * Issues a GET.
     *
     * @return the exchange, or empty if it failed, timed out, or was refused by the budget
     */
    public Optional<HttpRequestResponse> get(String url, int timeoutMs, Budget budget,
                                             Cancellation cancellation) {
        return send(HttpRequest.httpRequestFromUrl(url), hostOf(url), timeoutMs, budget, cancellation);
    }

    public Optional<HttpRequestResponse> send(HttpRequest request, String host, int timeoutMs,
                                              Budget budget, Cancellation cancellation) {
        cancellation.check();
        if (!budget.tryConsume()) {
            throw new BudgetExhaustedException(
                    "request budget of " + budget.total() + " exhausted");
        }

        RequestOptions options = RequestOptions.requestOptions()
                .withResponseTimeout(Math.max(1_000, timeoutMs));

        try {
            return Optional.ofNullable(limiter.call(host, cancellation, () -> {
                sent.incrementAndGet();
                var exchange = api.http().sendRequest(request, options);
                // Feed the outcome back so a host that starts rate limiting slows us down
                // automatically rather than us hammering a block page.
                limiter.adaptive().observe(host, statusOf(exchange));
                return exchange;
            }));
        } catch (Cancellation.CancelledException e) {
            throw e;
        } catch (Exception e) {
            // A dead host is normal during recon and must not abort a scan.
            limiter.adaptive().observe(host, -1);
            log.debug("request to " + host + " failed: " + e);
            return Optional.empty();
        }
    }

    /** Status code of an exchange, or -1 if there was no usable response. */
    public static int statusOf(HttpRequestResponse exchange) {
        try {
            return (exchange == null || exchange.response() == null)
                    ? -1 : exchange.response().statusCode();
        } catch (RuntimeException e) {
            return -1;
        }
    }

    public static String bodyOf(HttpRequestResponse exchange) {
        try {
            return (exchange == null || exchange.response() == null)
                    ? "" : exchange.response().bodyToString();
        } catch (RuntimeException e) {
            return "";
        }
    }

    private static String hostOf(String url) {
        try {
            String host = URI.create(url).getHost();
            return (host == null) ? "" : host;
        } catch (RuntimeException e) {
            return "";
        }
    }
}
