package com.ffffff.miner.param.cache;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.core.Urls;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.ParamSettings;
import com.ffffff.miner.store.LiveEvidenceRef;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Tests whether input that changes a response is excluded from the cache key.
 *
 * <p>The condition that matters is a conjunction, and confirming both halves is what
 * separates a real finding from a guess:
 *
 * <ol>
 *   <li>the input changes the response, and
 *   <li>the cache does not consider it part of the key
 * </ol>
 *
 * <p>Method: send the input with a unique cachebuster so the poisoned copy lands in its
 * own cache entry, then request the same URL <em>without</em> the input but with the same
 * cachebuster. If the change comes back, an unkeyed input reached a shared cache - and
 * the cachebuster means the damage stayed in an entry nobody else will request.
 */
public final class CachePoisonScan {

    /** Headers worth testing, most likely to be both reflected and unkeyed first. */
    private static final String[] CANDIDATE_HEADERS = {
            "X-Forwarded-Host", "X-Host", "X-Forwarded-Server", "X-HTTP-Host-Override",
            "Forwarded", "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Scheme",
            "X-Forwarded-Proto", "X-Forwarded-Port", "X-Forwarded-Prefix",
            "X-Original-Host", "X-Backend-Host", "X-Real-IP", "X-Forwarded-For"};

    private final MinerHttpClient http;
    private final ParamSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public CachePoisonScan(MinerHttpClient http, ParamSettings settings,
                           FindingSink sink, MinerLog.Tagged log) {
        this.http = http;
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder("param.cache-poison", "Web cache poisoning")
                .group(FindingType.Group.PARAM_MINING)
                .order(30)
                .requires(ScanDescriptor.Requirement.REQUEST)
                .settingsPrefix("fm.param.")
                .description("Tests whether headers that change the response are excluded from "
                        + "the cache key. Every probe carries a unique cachebuster, so a "
                        + "confirmed poisoning lands in an entry nobody else will request.")
                .launcher(this::run)
                .build();
    }

    private void run(ScanRequest request) {
        for (ScanTarget target : request.targets()) {
            request.handle().cancellation().check();
            testOne(target, request);
            request.handle().advance();
        }
    }

    private void testOne(ScanTarget target, ScanRequest request) {
        MinerHttpClient.Budget budget = new MinerHttpClient.Budget(
                request.settings().integer(settings.maxRequestsPerScan));
        int timeout = 15_000;
        HttpRequest base = target.message().request();

        // Is there a cache in front of this at all? If not, nothing here can be poisoned
        // and the requests would be wasted.
        Optional<HttpRequestResponse> baseline =
                http.send(base, target.host(), timeout, budget, request.handle().cancellation());
        if (baseline.isEmpty()) {
            return;
        }
        CacheIndicators.Verdict verdict = CacheIndicators.inspect(baseline.get());
        if (!verdict.cacheable()) {
            log.debug("no cache in front of " + target.url() + "; skipping");
            return;
        }
        log.info("cache detected on " + target.url() + ": " + verdict.describe());

        request.handle().setTotal(CANDIDATE_HEADERS.length);
        String baseBody = MinerHttpClient.bodyOf(baseline.get());

        for (String header : CANDIDATE_HEADERS) {
            request.handle().cancellation().check();
            request.handle().advance();
            try {
                probe(target, request, base, header, baseBody, verdict, timeout, budget);
            } catch (MinerHttpClient.BudgetExhaustedException e) {
                log.warn("cache poisoning budget exhausted on " + target.url());
                return;
            }
        }
    }

    private void probe(ScanTarget target, ScanRequest request, HttpRequest base, String header,
                       String baseBody, CacheIndicators.Verdict verdict, int timeout,
                       MinerHttpClient.Budget budget) {
        String buster = CacheIndicators.cachebuster();
        String marker = "am" + buster + ".example.net";
        String bustedPath = withCachebuster(base.path(), buster);

        // 1. Poison: send the header, isolated to our own cache entry.
        HttpRequest poison = base.withPath(bustedPath)
                .withAddedHeader(HttpHeader.httpHeader(header, marker));
        Optional<HttpRequestResponse> poisoned =
                http.send(poison, target.host(), timeout, budget, request.handle().cancellation());
        if (poisoned.isEmpty()) {
            return;
        }
        String poisonedBody = MinerHttpClient.bodyOf(poisoned.get());
        if (!poisonedBody.contains(marker)) {
            // The header did not reach the response, so there is nothing to poison with.
            return;
        }

        // 2. Confirm: same URL, same cachebuster, header removed.
        HttpRequest clean = base.withPath(bustedPath);
        Optional<HttpRequestResponse> replayed =
                http.send(clean, target.host(), timeout, budget, request.handle().cancellation());
        if (replayed.isEmpty()) {
            return;
        }
        String replayedBody = MinerHttpClient.bodyOf(replayed.get());
        if (!replayedBody.contains(marker)) {
            // Reflected but keyed: each variant gets its own cache entry, which is
            // correct behaviour and not a finding.
            return;
        }

        // 3. Second, independent cachebuster. A single confirmation can be a coincidence
        //    of timing or a sticky upstream connection; requiring the whole sequence to
        //    reproduce under a fresh key is what makes this reportable.
        if (!reproduces(target, request, base, header, timeout, budget)) {
            log.debug(header + " on " + target.url() + " did not reproduce under a second "
                    + "cachebuster; not reporting");
            return;
        }

        report(target, header, marker, verdict, poisoned.get());
    }

    private boolean reproduces(ScanTarget target, ScanRequest request, HttpRequest base,
                               String header, int timeout, MinerHttpClient.Budget budget) {
        String buster = CacheIndicators.cachebuster();
        String marker = "am" + buster + ".example.net";
        String path = withCachebuster(base.path(), buster);

        Optional<HttpRequestResponse> poison = http.send(
                base.withPath(path).withAddedHeader(HttpHeader.httpHeader(header, marker)),
                target.host(), timeout, budget, request.handle().cancellation());
        if (poison.isEmpty() || !MinerHttpClient.bodyOf(poison.get()).contains(marker)) {
            return false;
        }
        Optional<HttpRequestResponse> replay = http.send(base.withPath(path),
                target.host(), timeout, budget, request.handle().cancellation());
        return replay.isPresent() && MinerHttpClient.bodyOf(replay.get()).contains(marker);
    }

    private void report(ScanTarget target, String header, String marker,
                        CacheIndicators.Verdict verdict, HttpRequestResponse evidence) {
        List<Evidence> rows = new ArrayList<>();
        rows.add(Evidence.of(header, "unkeyed and reflected"));
        rows.add(Evidence.of(marker, "injected value returned to a request that did not send it"));
        for (String indicator : verdict.evidence()) {
            rows.add(Evidence.of(indicator, "cache indicator"));
        }

        sink.accept(FindingDraft.of(FindingType.CACHE_POISONING, new LiveEvidenceRef(evidence))
                .title("Web cache poisoning via " + header)
                .discriminator("cache-poison " + header)
                .severity(Severity.HIGH)
                .confidence(Confidence.FIRM)
                .detail("The " + header + " header changes this response but is not part of the "
                        + "cache key.\n\nA value injected through it was returned to a later "
                        + "request that did not send the header, which means the cache stored "
                        + "and re-served attacker-controlled content.\n\nConfirmed twice under "
                        + "two independent cachebusters. Every probe used a unique cachebuster, "
                        + "so the poisoned entries are ones no real visitor will request - the "
                        + "live cache was not affected.\n\nCache: " + verdict.describe())
                .attribute("header", header)
                .attribute("cacheProvider", verdict.provider())
                .evidence(rows)
                .build());
        log.info("cache poisoning confirmed on " + target.url() + " via " + header);
    }

    /** Appends a unique query parameter so a probe gets its own cache entry. */
    static String withCachebuster(String path, String buster) {
        String separator = (path.indexOf('?') >= 0) ? "&" : "?";
        return path + separator + "ambuster=" + buster;
    }

    /** Path used by the cache-deception check; see {@link CacheDeceptionScan}. */
    static String pathOf(String url) {
        return Urls.path(url);
    }
}
