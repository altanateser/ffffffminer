package com.ffffff.miner.param.cache;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Works out whether a response came from a cache, and which one.
 *
 * <p>param-miner's cache detection is Varnish and Squid era. The modern edge is
 * Cloudflare, Fastly, Akamai, Vercel and Netlify, each with its own headers and its own
 * vocabulary for a hit - {@code cf-cache-status: HIT}, {@code x-vercel-cache: HIT},
 * {@code x-cache: TCP_MEM_HIT}. Missing them means cache-poisoning checks silently
 * conclude "not cached" on exactly the infrastructure most sites actually run behind.
 */
public final class CacheIndicators {

    /** What a response tells us about caching. */
    public record Verdict(boolean cacheable, boolean served, String provider, List<String> evidence) {

        /** Nothing suggested a cache at all. */
        static Verdict none() {
            return new Verdict(false, false, "", List.of());
        }

        public String describe() {
            if (!cacheable) {
                return "no cache indicators";
            }
            return (served ? "served from " : "cacheable by ")
                    + (provider.isEmpty() ? "an intermediary cache" : provider);
        }
    }

    /** Header name to the provider it identifies. */
    private static final String[][] PROVIDER_HEADERS = {
            {"cf-cache-status", "Cloudflare"},
            {"cf-ray", "Cloudflare"},
            {"x-vercel-cache", "Vercel"},
            {"x-nf-request-id", "Netlify"},
            {"x-served-by", "Fastly"},
            {"x-cache-hits", "Fastly"},
            {"x-fastly-request-id", "Fastly"},
            {"x-akamai-request-id", "Akamai"},
            {"akamai-cache-status", "Akamai"},
            {"x-amz-cf-id", "CloudFront"},
            {"x-amz-cf-pop", "CloudFront"},
            {"x-varnish", "Varnish"},
            {"x-drupal-cache", "Drupal"},
            {"x-litespeed-cache", "LiteSpeed"},
            {"x-proxy-cache", "nginx"},
            {"x-iinfo", "Imperva"},
            {"x-sucuri-cache", "Sucuri"},
            {"x-azure-ref", "Azure Front Door"},
    };

    /** Values in a cache-status header that mean the response was served from cache. */
    private static final String[] HIT_MARKERS = {
            "hit", "tcp_hit", "tcp_mem_hit", "tcp_refresh_hit", "stale", "revalidated"};

    private CacheIndicators() {
    }

    public static Verdict inspect(HttpRequestResponse exchange) {
        List<HttpHeader> headers;
        try {
            if (exchange == null || exchange.response() == null) {
                return Verdict.none();
            }
            headers = exchange.response().headers();
        } catch (RuntimeException e) {
            return Verdict.none();
        }

        List<String> evidence = new ArrayList<>();
        String provider = "";
        boolean cacheable = false;
        boolean served = false;

        for (HttpHeader header : headers) {
            String name = header.name().toLowerCase(Locale.ROOT);
            String value = header.value() == null ? "" : header.value().trim();
            String lowerValue = value.toLowerCase(Locale.ROOT);

            for (String[] mapping : PROVIDER_HEADERS) {
                if (name.equals(mapping[0])) {
                    cacheable = true;
                    if (provider.isEmpty()) {
                        provider = mapping[1];
                    }
                    evidence.add(header.name() + ": " + value);
                    if (isHit(lowerValue)) {
                        served = true;
                    }
                }
            }

            switch (name) {
                case "age" -> {
                    cacheable = true;
                    evidence.add("Age: " + value);
                    // A non-zero Age is the most reliable single signal that a shared
                    // cache is holding this response right now.
                    if (!value.equals("0")) {
                        served = true;
                    }
                }
                case "x-cache", "x-cache-status", "x-cache-lookup" -> {
                    cacheable = true;
                    evidence.add(header.name() + ": " + value);
                    if (isHit(lowerValue)) {
                        served = true;
                    }
                }
                case "cache-control", "surrogate-control", "cloudflare-cdn-cache-control",
                     "cdn-cache-control" -> {
                    evidence.add(header.name() + ": " + value);
                    // Surrogate and CDN-specific directives are read by the edge and not
                    // by the browser, so they can permit shared caching even when
                    // Cache-Control says private.
                    if (!name.equals("cache-control")
                            || (!lowerValue.contains("no-store") && !lowerValue.contains("private"))) {
                        cacheable = cacheable || lowerValue.contains("max-age")
                                || lowerValue.contains("s-maxage") || lowerValue.contains("public");
                    }
                }
                case "surrogate-key", "cache-tag", "x-cache-tags" -> {
                    cacheable = true;
                    evidence.add(header.name() + ": " + value);
                }
                case "via" -> {
                    cacheable = true;
                    evidence.add("Via: " + value);
                }
                default -> {
                    // Not a cache header.
                }
            }
        }
        return new Verdict(cacheable, served, provider, evidence);
    }

    private static boolean isHit(String lowerValue) {
        for (String marker : HIT_MARKERS) {
            if (lowerValue.equals(marker) || lowerValue.startsWith(marker + " ")
                    || lowerValue.contains(" " + marker)) {
                return true;
            }
        }
        return false;
    }

    /** A value unlikely to collide with anything, for busting a cache key. */
    public static String cachebuster() {
        return "am" + Long.toString(
                Math.abs(java.util.concurrent.ThreadLocalRandom.current().nextLong()), 36);
    }
}
