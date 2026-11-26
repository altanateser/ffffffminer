package com.ffffff.miner.js.domains;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Finds hostnames belonging to the target's own organisation.
 *
 * <p>Two fixes over upstream, both of which change what you actually see:
 *
 * <ul>
 *   <li>The registrable domain comes from the Public Suffix List, so a {@code .co.uk}
 *       target no longer collapses to {@code co.uk} and start reporting every unrelated
 *       UK domain in the file.
 *   <li>Matching requires a label boundary, so {@code notexample.com} is no longer
 *       treated as a subdomain of {@code example.com} - upstream's {@code endsWith}
 *       accepted it.
 * </ul>
 *
 * <p>Hostnames are extracted with one generic pattern and then filtered against the
 * target's registrable domain, rather than building a per-target regex. That keeps the
 * pattern prefilterable and avoids recompiling a regex for every response.
 */
public final class SubdomainsAnalyzer implements Analyzer {

    private final PatternSet patterns;
    private final PublicSuffixList publicSuffixList;
    private final JsSettings settings;

    public SubdomainsAnalyzer(RegexEngine engine, PublicSuffixList publicSuffixList,
                              JsSettings settings) {
        this.publicSuffixList = publicSuffixList;
        this.settings = settings;
        this.patterns = PatternSet.builder(engine)
                .maxMatchesPerPattern(5_000)
                // Any dotted hostname. Gated on the dot, which every hostname must have,
                // so the prefilter still eliminates responses with no dotted tokens.
                .add("hostname",
                        "\\b((?:[a-z0-9](?:[a-z0-9\\-]{0,61}[a-z0-9])?\\.){1,8}"
                                + "[a-z]{2,24})\\b",
                        RegexEngine.CASE_INSENSITIVE, 1, ".")
                .build();
    }

    @Override
    public String id() {
        return "js.subdomains";
    }

    @Override
    public String displayName() {
        return "Subdomains";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return new ContentClassifier.Kind[]{
                ContentClassifier.Kind.JAVASCRIPT,
                ContentClassifier.Kind.JSON,
                ContentClassifier.Kind.HTML,
                ContentClassifier.Kind.SOURCE_MAP,
                ContentClassifier.Kind.CSS};
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty()) {
            return;
        }
        String host = hostOf(context.url());
        if (host.isEmpty()) {
            return;
        }
        String registrable = publicSuffixList.registrableDomain(host);
        if (registrable.isEmpty() || registrable.equals(host) && !host.contains(".")) {
            return;
        }

        PatternSet.Result result = patterns.scan(context.body());
        context.cancellation().check();

        Set<String> found = new LinkedHashSet<>();
        int maxResults = context.settings().integer(settings.maxEndpoints);

        for (PatternSet.PatternMatch match : result.matches()) {
            if (found.size() >= maxResults) {
                break;
            }
            String candidate = match.value().toLowerCase(Locale.ROOT);
            if (isInteresting(candidate, registrable, host)) {
                found.add(candidate);
            }
        }
        if (found.isEmpty()) {
            return;
        }

        List<Evidence> evidence = new ArrayList<>(found.size());
        for (String subdomain : found) {
            evidence.add(Evidence.of(subdomain, "resolves under " + registrable));
        }

        context.report(context.draft(FindingType.SUBDOMAINS)
                .detail(found.size() + " hostname(s) under " + registrable
                        + " referenced by " + context.url()
                        + ".\n\nThese belong to the same registrable domain as the target, so "
                        + "they are in the same organisation's control - often including "
                        + "internal, staging and admin hosts that are not linked from anywhere.")
                .attribute("registrableDomain", registrable)
                .attribute("count", Integer.toString(found.size()))
                .evidence(evidence)
                .build());
    }

    /**
     * A hostname is worth reporting if it is under the same registrable domain but is
     * not the host we already know about.
     */
    private boolean isInteresting(String candidate, String registrable, String currentHost) {
        if (!PublicSuffixList.isSubdomainOf(candidate, registrable)) {
            return false;
        }
        if (candidate.equals(currentHost) || candidate.equals(registrable)) {
            return false;
        }
        if (candidate.equals("www." + registrable) || candidate.equals("www." + currentHost)) {
            return false;
        }
        // A bare public suffix is not a host.
        return !candidate.equals(publicSuffixList.publicSuffixOf(candidate));
    }

    private static String hostOf(String url) {
        try {
            String host = URI.create(url).getHost();
            return (host == null) ? "" : host.toLowerCase(Locale.ROOT);
        } catch (RuntimeException e) {
            return "";
        }
    }
}
