package com.ffffff.miner.js.deps;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;

import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Asks registries whether a package name is taken, with caching and a reachability gate.
 *
 * <p>Caching is not an optimisation here, it is a correctness and courtesy requirement: a
 * large bundle references the same few hundred packages over and over, and without a
 * cache one scan would hammer a public registry with thousands of duplicate lookups and
 * get itself rate limited - which then produces {@code UNKNOWN} verdicts and silently
 * degrades the results.
 */
public final class RegistryClient {

    private final MinerHttpClient http;
    private final MinerLog.Tagged log;
    private final Map<String, Ecosystem.Verdict> cache = new ConcurrentHashMap<>();
    private final Map<Ecosystem, Boolean> reachable = new EnumMap<>(Ecosystem.class);

    public RegistryClient(MinerHttpClient http, MinerLog.Tagged log) {
        this.http = http;
        this.log = log;
    }

    /**
     * Checks a registry once per scan before using it.
     *
     * <p>Without this, a blocked outbound connection or a captive portal turns every
     * lookup into {@code UNKNOWN}, and the scan quietly finds nothing while looking like
     * it worked.
     */
    public synchronized boolean isReachable(Ecosystem ecosystem, int timeoutMs,
                                            MinerHttpClient.Budget budget, Cancellation cancellation) {
        Boolean known = reachable.get(ecosystem);
        if (known != null) {
            return known;
        }
        Optional<HttpRequestResponse> probe =
                http.get(ecosystem.healthCheckUrl(), timeoutMs, budget, cancellation);
        int status = probe.map(MinerHttpClient::statusOf).orElse(-1);
        boolean ok = status >= 200 && status < 400;
        if (!ok) {
            log.warn(ecosystem.displayName() + " is not reachable (status " + status
                    + "); its packages will not be checked rather than being reported as "
                    + "unclaimed on no evidence");
        }
        reachable.put(ecosystem, ok);
        return ok;
    }

    /** Looks up one name, consulting the cache first. */
    public Ecosystem.Verdict lookup(Ecosystem ecosystem, String name, int timeoutMs,
                                    MinerHttpClient.Budget budget, Cancellation cancellation) {
        if (!ecosystem.isValidName(name)) {
            return Ecosystem.Verdict.UNKNOWN;
        }
        String key = ecosystem.name() + " " + name;
        Ecosystem.Verdict cached = cache.get(key);
        if (cached != null) {
            return cached;
        }

        Optional<HttpRequestResponse> response =
                http.get(ecosystem.lookupUrl(name), timeoutMs, budget, cancellation);
        Ecosystem.Verdict verdict = response
                .map(r -> ecosystem.interpret(MinerHttpClient.statusOf(r), MinerHttpClient.bodyOf(r)))
                .orElse(Ecosystem.Verdict.UNKNOWN);

        // Only definite answers are cached; an UNKNOWN may just be a transient failure.
        if (verdict != Ecosystem.Verdict.UNKNOWN) {
            cache.put(key, verdict);
        }
        return verdict;
    }

    /**
     * For a scoped npm package, checks whether the organisation itself exists.
     *
     * <p>A missing organisation is worse than a missing package: an attacker can claim
     * the whole scope and then publish anything under it.
     */
    public Ecosystem.Verdict lookupNpmOrganisation(String organisation, int timeoutMs,
                                                   MinerHttpClient.Budget budget,
                                                   Cancellation cancellation) {
        String key = "NPM_ORG " + organisation;
        Ecosystem.Verdict cached = cache.get(key);
        if (cached != null) {
            return cached;
        }
        Optional<HttpRequestResponse> response = http.get(
                "https://www.npmjs.com/org/" + organisation, timeoutMs, budget, cancellation);
        int status = response.map(MinerHttpClient::statusOf).orElse(-1);

        Ecosystem.Verdict verdict;
        if (status == 404) {
            verdict = Ecosystem.Verdict.UNCLAIMED;
        } else if (status >= 200 && status < 400) {
            verdict = Ecosystem.Verdict.CLAIMED;
        } else {
            verdict = Ecosystem.Verdict.UNKNOWN;
        }
        if (verdict != Ecosystem.Verdict.UNKNOWN) {
            cache.put(key, verdict);
        }
        return verdict;
    }

    public int cacheSize() {
        return cache.size();
    }

    /** Organisation part of a scoped name such as {@code @acme/widget}. */
    public static Optional<String> scopeOf(String name) {
        if (name == null || !name.startsWith("@")) {
            return Optional.empty();
        }
        int slash = name.indexOf('/');
        if (slash <= 1) {
            return Optional.empty();
        }
        return Optional.of(name.substring(1, slash));
    }
}
