package com.ffffff.miner.param.cache;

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
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.ParamSettings;
import com.ffffff.miner.store.LiveEvidenceRef;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Tests for web cache deception: a cache storing a personalised page as if it were a
 * static asset.
 *
 * <p>Distinct from cache poisoning and absent from both upstream tools. The attack is the
 * mirror image: instead of putting attacker content into a victim's cache entry, it
 * tricks the cache into storing the <em>victim's</em> content where the attacker can
 * fetch it. Request {@code /account/profile/nonexistent.css}, the origin ignores the
 * suffix and serves the account page, the edge sees {@code .css} and caches it - and now
 * the attacker requests the same URL and gets someone else's account page.
 *
 * <p>Detection is careful about what it claims. Confirming an actual cross-user leak
 * would require a second identity, so this reports the <em>precondition</em>: the origin
 * ignores an appended path segment and returns the same authenticated content, while the
 * edge treats the URL as cacheable.
 */
public final class CacheDeceptionScan {

    /** Suffixes edges commonly treat as static regardless of what the origin returns. */
    private static final String[] DECEPTION_SUFFIXES = {
            ".css", ".js", ".jpg", ".png", ".ico", ".svg", ".woff2", ".txt", ".json"};

    /** Delimiters that make an origin stop parsing before the suffix does. */
    private static final String[] DELIMITERS = {"/", "%2f", ";", "%3b", "?", "%23", "."};

    private final MinerHttpClient http;
    private final ParamSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public CacheDeceptionScan(MinerHttpClient http, ParamSettings settings,
                              FindingSink sink, MinerLog.Tagged log) {
        this.http = http;
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder("param.cache-deception", "Web cache deception")
                .group(FindingType.Group.PARAM_MINING)
                .order(32)
                .requires(ScanDescriptor.Requirement.RESPONSE)
                .settingsPrefix("fm.param.")
                .description("Tests whether appending a static-looking suffix makes an edge "
                        + "cache store a personalised page. Best run against an authenticated "
                        + "request.")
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

        Optional<HttpRequestResponse> baseline =
                http.send(base, target.host(), timeout, budget, request.handle().cancellation());
        if (baseline.isEmpty() || MinerHttpClient.statusOf(baseline.get()) != 200) {
            return;
        }
        String baseBody = MinerHttpClient.bodyOf(baseline.get());
        if (baseBody.isBlank()) {
            return;
        }

        // A page with no personal content cannot leak anything worth having, and every
        // static asset would otherwise look like a finding.
        if (!looksPersonalised(baseline.get(), baseBody)) {
            log.debug(target.url() + " shows no sign of being personalised; skipping deception");
            return;
        }

        String basePath = base.path();
        int queryStart = basePath.indexOf('?');
        String pathOnly = (queryStart < 0) ? basePath : basePath.substring(0, queryStart);
        String query = (queryStart < 0) ? "" : basePath.substring(queryStart);

        request.handle().setTotal(DELIMITERS.length * DECEPTION_SUFFIXES.length);

        for (String delimiter : DELIMITERS) {
            for (String suffix : DECEPTION_SUFFIXES) {
                request.handle().cancellation().check();
                request.handle().advance();
                try {
                    if (probe(target, request, base, pathOnly, query, delimiter, suffix,
                            baseBody, timeout, budget)) {
                        return; // one confirmed variant is enough to act on
                    }
                } catch (MinerHttpClient.BudgetExhaustedException e) {
                    return;
                }
            }
        }
    }

    private boolean probe(ScanTarget target, ScanRequest request, HttpRequest base,
                          String pathOnly, String query, String delimiter, String suffix,
                          String baseBody, int timeout, MinerHttpClient.Budget budget) {
        String buster = CacheIndicators.cachebuster();
        String deceptivePath = pathOnly + delimiter + "am" + buster + suffix + query;

        Optional<HttpRequestResponse> response = http.send(base.withPath(deceptivePath),
                target.host(), timeout, budget, request.handle().cancellation());
        if (response.isEmpty() || MinerHttpClient.statusOf(response.get()) != 200) {
            return false;
        }

        String body = MinerHttpClient.bodyOf(response.get());
        // The origin must have ignored the suffix and served the same page.
        if (!isSubstantiallySame(baseBody, body)) {
            return false;
        }

        CacheIndicators.Verdict verdict = CacheIndicators.inspect(response.get());
        if (!verdict.cacheable()) {
            return false;
        }

        // Fetch it again: if it now comes back from cache, the edge really did store the
        // personalised response under a URL an attacker chooses.
        Optional<HttpRequestResponse> second = http.send(base.withPath(deceptivePath),
                target.host(), timeout, budget, request.handle().cancellation());
        boolean servedFromCache = second.isPresent()
                && CacheIndicators.inspect(second.get()).served()
                && isSubstantiallySame(baseBody, MinerHttpClient.bodyOf(second.get()));

        report(target, deceptivePath, delimiter, suffix, verdict, servedFromCache, response.get());
        return servedFromCache;
    }

    /**
     * Whether a response looks specific to the current session.
     *
     * <p>Deliberately conservative: without this, every cacheable static page on the site
     * would be reported.
     */
    private static boolean looksPersonalised(HttpRequestResponse exchange, String body) {
        try {
            for (var header : exchange.response().headers()) {
                String name = header.name().toLowerCase(java.util.Locale.ROOT);
                if (name.equals("set-cookie")) {
                    return true;
                }
                if (name.equals("cache-control")
                        && header.value().toLowerCase(java.util.Locale.ROOT).contains("private")) {
                    return true;
                }
            }
        } catch (RuntimeException e) {
            // Fall through to the body check.
        }
        String lower = body.toLowerCase(java.util.Locale.ROOT);
        for (String marker : new String[]{
                "logout", "sign out", "my account", "csrf", "authenticity_token",
                "profile", "dashboard", "welcome back"}) {
            if (lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }

    /** Same page, allowing for a timestamp or token differing between two fetches. */
    private static boolean isSubstantiallySame(String a, String b) {
        if (a.isBlank() || b.isBlank()) {
            return false;
        }
        int shorter = Math.min(a.length(), b.length());
        int longer = Math.max(a.length(), b.length());
        return longer > 0 && ((double) shorter / longer) > 0.9;
    }

    private void report(ScanTarget target, String path, String delimiter, String suffix,
                        CacheIndicators.Verdict verdict, boolean confirmed,
                        HttpRequestResponse evidence) {
        List<Evidence> rows = new ArrayList<>();
        rows.add(Evidence.of(path, "returned the personalised page"));
        rows.add(Evidence.of(delimiter + "<name>" + suffix, "delimiter and suffix used"));
        for (String indicator : verdict.evidence()) {
            rows.add(Evidence.of(indicator, "cache indicator"));
        }

        sink.accept(FindingDraft.of(FindingType.CACHE_POISONING, new LiveEvidenceRef(evidence))
                .title("Web cache deception via " + delimiter + "*" + suffix)
                .discriminator("cache-deception " + delimiter + suffix)
                .severity(confirmed ? Severity.HIGH : Severity.MEDIUM)
                .confidence(confirmed ? Confidence.FIRM : Confidence.TENTATIVE)
                .detail("Appending a static-looking suffix to this path returns the same "
                        + "personalised page, and the edge treats the result as cacheable"
                        + (confirmed ? " - a second request was served from cache." : ".")
                        + "\n\nIf an attacker can make a victim visit such a URL, the victim's "
                        + "authenticated page may be stored under a URL the attacker chooses "
                        + "and can then retrieve.\n\n"
                        + (confirmed
                        ? "Confirmed: the second fetch came from the cache."
                        : "Not confirmed as served from cache - the preconditions hold but "
                        + "the storage step was not observed, so verify manually.")
                        + "\n\nThis check does not attempt a cross-user leak, which would "
                        + "require a second identity. Cache: " + verdict.describe())
                .attribute("delimiter", delimiter)
                .attribute("suffix", suffix)
                .attribute("cacheProvider", verdict.provider())
                .evidence(rows)
                .build());
    }
}
