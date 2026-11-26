package com.ffffff.miner.core;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.sitemap.SiteMapFilter;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Expands a selection into every related entry in Burp's site map.
 *
 * <p>"Analyse this site's JavaScript" should not mean "analyse the one file you happened
 * to right-click". js-miner did the same thing, but its filter was
 * {@code url.getPath().endsWith("." + ext)} with no scope check and no Content-Type
 * check - so JavaScript served from an extensionless path, or a URL whose extension was
 * followed by a query string, was silently skipped. Classification here goes through
 * {@link ContentClassifier} instead.
 */
public final class SiteMapExpander {

    private final MontoyaApi api;
    private final int maxEntries;

    public SiteMapExpander(MontoyaApi api, int maxEntries) {
        this.api = api;
        this.maxEntries = maxEntries;
    }

    /**
     * Collects every site-map entry for the hosts in {@code seeds} whose content matches
     * {@code kinds}.
     *
     * @return de-duplicated targets, always including the seeds themselves when they match
     */
    public Expansion expand(List<ScanTarget> seeds, ContentClassifier.Kind... kinds) {
        Map<String, ScanTarget> unique = new LinkedHashMap<>();
        boolean truncated = false;

        for (ScanTarget seed : seeds) {
            if (seed.host().isEmpty()) {
                continue;
            }
            String prefix = (seed.secure() ? "https://" : "http://") + seed.authority();
            List<HttpRequestResponse> entries;
            try {
                entries = api.siteMap().requestResponses(SiteMapFilter.prefixFilter(prefix));
            } catch (RuntimeException e) {
                entries = List.of();
            }

            for (HttpRequestResponse entry : entries) {
                if (unique.size() >= maxEntries) {
                    truncated = true;
                    break;
                }
                ScanTarget target = ScanTarget.of(entry);
                if (!target.hasResponse() || target.url().isEmpty()) {
                    continue;
                }
                if (kinds.length > 0 && !ContentClassifier.matchesAny(entry, kinds)) {
                    continue;
                }
                // Key on the query-stripped URL: the same bundle served with different
                // cachebusters is one file, not several.
                unique.putIfAbsent(Urls.withoutQuery(target.url()), target);
            }
            if (truncated) {
                break;
            }
        }

        return new Expansion(new ArrayList<>(unique.values()), truncated);
    }

    /**
     * @param targets   what to scan
     * @param truncated true if the cap was hit, so the caller can say so rather than
     *                  silently under-reporting
     */
    public record Expansion(List<ScanTarget> targets, boolean truncated) {
    }
}
