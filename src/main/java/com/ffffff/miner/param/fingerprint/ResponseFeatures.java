package com.ffffff.miner.param.fingerprint;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.ffffff.miner.core.AhoCorasick;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * A numeric fingerprint of one response.
 *
 * <p>Parameter mining works by asking "did this response change?" tens of thousands of
 * times, so the comparison has to be cheap and, more importantly, stable: a feature that
 * wobbles on its own produces a false discovery for every bucket tested.
 *
 * <p>Upstream used Burp's {@code analyzeResponseVariations}. Montoya still exposes an
 * equivalent, but it only reports <em>which</em> attributes vary, never their values, so
 * you cannot compare a single candidate against a baseline without mutating the
 * analyser's own state. It is also HTML-parsing-heavy across 33 attributes. This computes
 * the same idea directly, in two linear passes.
 */
public final class ResponseFeatures {

    /**
     * Keywords counted in every response.
     *
     * <p>Chosen because their frequency shifts when an application takes a different code
     * path - an error page, a validation branch, a stack trace - even when the overall
     * length barely moves.
     */
    static final String[] KEYWORDS = {
            ",", "true", "false", "null", "[]", "{}", "</html>", "error", "exception",
            "invalid", "warning", "stack", "sql syntax", "undefined", "divide", "ora-",
            "infinity", "<script", "<div", "<input", "<form", "denied", "forbidden",
            "unauthorized", "missing", "required"};

    private static final AhoCorasick KEYWORD_MATCHER = buildMatcher();

    private static AhoCorasick buildMatcher() {
        AhoCorasick.Builder builder = AhoCorasick.builder(true);
        for (String keyword : KEYWORDS) {
            builder.add(keyword);
        }
        return builder.build();
    }

    /** Feature slots. Order defines the index into {@link #values()}. */
    public enum Feature {
        STATUS_CODE,
        BODY_LENGTH,
        HEADER_COUNT,
        HEADER_NAMES_HASH,
        FIRST_LINE_HASH,
        NEWLINES,
        SPACES,
        TAGS,
        EQUALS,
        QUOTES,
        SEMICOLONS,
        WORD_COUNT,
        CANARY_REFLECTIONS;

        static final Feature[] ALL = values();
    }

    /** Index of the first keyword count within the values array. */
    private static final int KEYWORD_OFFSET = Feature.ALL.length;

    private final int[] values;

    private ResponseFeatures(int[] values) {
        this.values = values;
    }

    /** Package-private construction from raw slots; see {@link TestFeatures}. */
    static ResponseFeatures fromValues(int[] values) {
        int[] copy = new int[slotCount()];
        System.arraycopy(values, 0, copy, 0, Math.min(values.length, copy.length));
        return new ResponseFeatures(copy);
    }

    public static int slotCount() {
        return Feature.ALL.length + KEYWORDS.length;
    }

    /** Human-readable name of a slot, for the diagnostics panel. */
    public static String slotName(int slot) {
        return (slot < KEYWORD_OFFSET)
                ? Feature.ALL[slot].name()
                : "KEYWORD[" + KEYWORDS[slot - KEYWORD_OFFSET] + "]";
    }

    public int[] values() {
        return values;
    }

    public int value(Feature feature) {
        return values[feature.ordinal()];
    }

    /**
     * Extracts features.
     *
     * @param canary a token whose reflection count is tracked; may be null
     */
    public static ResponseFeatures of(HttpRequestResponse exchange, String canary) {
        HttpResponse response;
        try {
            response = exchange.response();
        } catch (RuntimeException e) {
            response = null;
        }
        if (response == null) {
            return new ResponseFeatures(new int[slotCount()]);
        }
        try {
            List<String> headerNames = new ArrayList<>();
            for (var header : response.headers()) {
                headerNames.add(header.name());
            }
            return of(response.statusCode(), headerNames, response.bodyToString(), canary);
        } catch (RuntimeException e) {
            return new ResponseFeatures(new int[slotCount()]);
        }
    }

    /**
     * Extracts features from a response's constituent parts.
     *
     * <p>Separate from the Montoya-typed entry point so the same extraction can run
     * against a plain HTTP client. That matters more than it sounds: it is what lets the
     * search algorithm be exercised against a real server without Burp in the loop, and
     * a fingerprinter that only works inside Burp is one that can only be verified inside
     * Burp.
     *
     * @param headerNames header names only - values such as Date and Set-Cookie change on
     *                    every request and would make a stable response look different
     */
    public static ResponseFeatures of(int statusCode, List<String> headerNames,
                                      String body, String canary) {
        int[] values = new int[slotCount()];
        values[Feature.STATUS_CODE.ordinal()] = statusCode;
        values[Feature.HEADER_COUNT.ordinal()] = headerNames.size();

        int nameHash = 1;
        for (String name : headerNames) {
            nameHash = 31 * nameHash + name.toLowerCase(java.util.Locale.ROOT).hashCode();
        }
        values[Feature.HEADER_NAMES_HASH.ordinal()] = nameHash;

        if (body == null) {
            body = "";
        }
        values[Feature.BODY_LENGTH.ordinal()] = body.length();

        int newlines = 0;
        int spaces = 0;
        int tags = 0;
        int equals = 0;
        int quotes = 0;
        int semicolons = 0;
        boolean inWord = false;
        int words = 0;
        int firstLineEnd = -1;

        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            switch (c) {
                case '\n' -> {
                    newlines++;
                    if (firstLineEnd < 0) {
                        firstLineEnd = i;
                    }
                }
                case ' ' -> spaces++;
                case '<' -> tags++;
                case '=' -> equals++;
                case '"', '\'' -> quotes++;
                case ';' -> semicolons++;
                default -> {
                    // no-op
                }
            }
            boolean wordChar = Character.isLetterOrDigit(c);
            if (wordChar && !inWord) {
                words++;
            }
            inWord = wordChar;
        }

        values[Feature.NEWLINES.ordinal()] = newlines;
        values[Feature.SPACES.ordinal()] = spaces;
        values[Feature.TAGS.ordinal()] = tags;
        values[Feature.EQUALS.ordinal()] = equals;
        values[Feature.QUOTES.ordinal()] = quotes;
        values[Feature.SEMICOLONS.ordinal()] = semicolons;
        values[Feature.WORD_COUNT.ordinal()] = words;

        // The shape of the opening line separates an HTML page from a JSON error from a
        // redirect body far more reliably than length does.
        int end = (firstLineEnd < 0) ? Math.min(body.length(), 120) : Math.min(firstLineEnd, 120);
        values[Feature.FIRST_LINE_HASH.ordinal()] = body.substring(0, end).hashCode();

        if (canary != null && !canary.isEmpty()) {
            values[Feature.CANARY_REFLECTIONS.ordinal()] = countOccurrences(body, canary);
        }

        int[] keywordCounts = KEYWORD_MATCHER.countAll(body);
        System.arraycopy(keywordCounts, 0, values, KEYWORD_OFFSET, keywordCounts.length);

        return new ResponseFeatures(values);
    }

    private static int countOccurrences(String haystack, String needle) {
        int count = 0;
        int from = haystack.indexOf(needle);
        while (from >= 0) {
            count++;
            from = haystack.indexOf(needle, from + needle.length());
        }
        return count;
    }

    @Override
    public String toString() {
        return Arrays.toString(values);
    }
}
