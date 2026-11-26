package com.ffffff.spidey.normalize;

import com.ffffff.spidey.model.HttpExchange;

import java.util.HashMap;
import java.util.Map;

/**
 * Decides which response bodies are worth holding in memory during an analysis.
 *
 * <p>A large proxy history held whole is gigabytes in Burp's own heap: fifty thousand entries
 * at a 64 KB body head is three. But a response body is only ever read for an endpoint's
 * exemplars - the first five requests the normalizer keeps for it - and every other request
 * contributes nothing but its status, headers and size. So bodies are kept for the first few
 * requests of each path <em>shape</em> and dropped for the rest.
 *
 * <p><b>Why this cannot lose an exemplar's body.</b> Bodies are kept for the first
 * {@link #PER_SHAPE} requests of each retention bucket, and every bucket is a subset of one
 * final endpoint. An exemplar is among the first five requests of its endpoint; every earlier
 * request in its bucket is an earlier request of that endpoint; so it is among the first five
 * of its bucket and keeps its body.
 *
 * <p>The bucket is the path with shape-recognised segments templated <em>and</em> the
 * cardinality rule applied online, as requests stream in. Shape alone is not enough: worded
 * slugs - {@code /product/red-shoes} - are each their own shape, so a catalogue of ten thousand
 * products would keep ten thousand bodies. Applying cardinality online is safe only if it is
 * never more aggressive than the final pass, and it cannot be: it marks a position variable
 * only once more than {@link TemplateBuilder#MIN_DISTINCT} distinct values have actually been
 * seen there, distinct counts only ever grow, so the final pass - which sees all of them -
 * reaches the same verdict. {@code BodyRetentionTest} checks this against the real normalizer
 * by requiring identical analysis output with and without retention.
 */
public final class BodyRetention {

    /** Must be at least the number of exemplars the normalizer keeps per endpoint. */
    public static final int PER_SHAPE = 5;

    private final Map<String, Integer> seen = new HashMap<>();

    /** Distinct literal values seen per (host, online-templated prefix), capped to bound memory. */
    private final Map<String, java.util.Set<String>> distinct = new HashMap<>();

    /** Enough to detect a non-version value among version-like ones; beyond that, irrelevant. */
    private static final int DISTINCT_CAP = 64;
    private long keptBytes;
    private long droppedBytes;

    /** Returns the exchange, with its response body removed if it can never be read. */
    public HttpExchange admit(HttpExchange exchange) {
        int count = seen.merge(shapeKey(exchange), 1, Integer::sum);
        if (count <= PER_SHAPE) {
            keptBytes += exchange.responseBody().length();
            return exchange;
        }
        droppedBytes += exchange.responseBody().length();
        return exchange.withoutResponseBody();
    }

    public long keptBytes() {
        return keptBytes;
    }

    public long droppedBytes() {
        return droppedBytes;
    }

    /**
     * The retention bucket: a refinement of the final endpoint key.
     *
     * <p>Mirrors {@link TemplateBuilder}'s rules exactly - never at position zero, never a
     * version vocabulary, more than {@link TemplateBuilder#MIN_DISTINCT} distinct values -
     * but decided with only the requests seen so far.
     */
    String shapeKey(HttpExchange exchange) {
        String[] segments = PathNormalizer.segments(exchange.path());
        StringBuilder prefix = new StringBuilder(64);
        for (int i = 0; i < segments.length; i++) {
            String placeholder = PathNormalizer.classify(segments[i]).placeholder();
            if (placeholder == null && i > 0) {
                java.util.Set<String> values = distinct.computeIfAbsent(
                        exchange.host() + " " + prefix, k -> new java.util.HashSet<>());
                if (values.size() < DISTINCT_CAP) {
                    values.add(segments[i]);
                }
                if (values.size() > TemplateBuilder.MIN_DISTINCT && !TemplateBuilder.allVersionLike(values)) {
                    placeholder = "{slug}";
                }
            }
            prefix.append('/').append(placeholder == null ? segments[i] : placeholder);
        }
        return exchange.method() + " " + exchange.host() + ":" + exchange.port() + " " + prefix;
    }
}
