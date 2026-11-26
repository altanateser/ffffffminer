package com.ffffff.spidey.model;

import com.ffffff.miner.core.MarkerRange;

/**
 * A pointer back to the exact bytes that justified a finding.
 *
 * <p>Deliberately does not hold the message. It holds the exchange id plus an offset range,
 * so the UI can re-render highlighted bytes on demand while the analysis result stays small
 * enough to keep for a whole engagement. {@code snippet} is a short excerpt kept inline
 * purely so the checklist can show a reason without a lookup.
 *
 * <p>{@code where} is one of {@code request-line}, {@code request-header},
 * {@code request-body}, {@code status-line}, {@code response-header}, {@code response-body}.
 * Offsets are relative to that part, and because bodies are decoded ISO-8859-1 they are
 * simultaneously character and byte offsets.
 */
public record Evidence(String exchangeId, String where, String snippet, int start, int end) {

    /** Longest snippet kept inline. Past this the UI should fetch the real bytes. */
    public static final int SNIPPET_LIMIT = 240;

    public Evidence {
        where = where == null ? "" : where;
        snippet = truncate(snippet == null ? "" : snippet);
        if (start < 0) {
            start = 0;
        }
        if (end < start) {
            end = start;
        }
    }

    public static Evidence of(String exchangeId, String where, String text, MarkerRange range) {
        return new Evidence(exchangeId, where, text, range.start(), range.end());
    }

    public MarkerRange range() {
        return new MarkerRange(start, end);
    }

    private static String truncate(String s) {
        if (s.length() <= SNIPPET_LIMIT) {
            return s;
        }
        return s.substring(0, SNIPPET_LIMIT - 1) + "…";
    }
}
