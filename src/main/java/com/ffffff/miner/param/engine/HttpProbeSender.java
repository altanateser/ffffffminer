package com.ffffff.miner.param.engine;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.fingerprint.ResponseFeatures;
import com.ffffff.miner.param.insertion.InsertionPoint;
import com.ffffff.miner.task.Cancellation;

import java.util.List;
import java.util.Optional;

/** The real {@link ProbeSender}: injects names into a request and sends it through Burp. */
public final class HttpProbeSender implements ProbeSender {

    private final MinerHttpClient http;
    private final HttpRequest baseRequest;
    private final String host;
    private final InsertionPoint insertionPoint;
    private final String canary;
    private final int timeoutMs;
    private final MinerHttpClient.Budget budget;
    private final Cancellation cancellation;
    private final MinerLog.Tagged log;
    private final java.util.concurrent.atomic.AtomicLong rejected =
            new java.util.concurrent.atomic.AtomicLong();

    public HttpProbeSender(MinerHttpClient http, HttpRequest baseRequest, String host,
                           InsertionPoint insertionPoint, String canary, int timeoutMs,
                           MinerHttpClient.Budget budget, Cancellation cancellation,
                           MinerLog.Tagged log) {
        this.http = http;
        this.baseRequest = baseRequest;
        this.host = host;
        this.insertionPoint = insertionPoint;
        this.canary = canary;
        this.timeoutMs = timeoutMs;
        this.budget = budget;
        this.cancellation = cancellation;
        this.log = log;
    }

    /** Probes refused before sending because they would not have carried their names. */
    public long rejectedCount() {
        return rejected.get();
    }

    @Override
    public Optional<Probe> send(List<String> names) {
        HttpRequest request = names.isEmpty()
                ? baseRequest
                : insertionPoint.inject(baseRequest, names, canary);

        // Refuse to send a probe that would not actually carry its names. Returning
        // empty makes the search shrink the batch and retry, which is exactly right -
        // sending it anyway would silently eliminate names that were never tested.
        RequestSanity.Check check =
                RequestSanity.check(request, names, insertionPoint.maxRequestBytes());
        if (!check.ok()) {
            if (rejected.incrementAndGet() == 1) {
                log.debug("splitting oversized probes for this target: " + check.detail());
            }
            return Optional.empty();
        }

        long started = System.nanoTime();
        Optional<HttpRequestResponse> response =
                http.send(request, host, timeoutMs, budget, cancellation);
        long elapsedMillis = (System.nanoTime() - started) / 1_000_000;

        return response.map(r -> new Probe(
                ResponseFeatures.of(r, canary), r, elapsedMillis));
    }
}
