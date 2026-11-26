package com.ffffff.miner.core;

import java.util.List;
import java.util.Objects;

/**
 * One concrete thing that was found - a secret value, a discovered parameter name, an
 * endpoint path.
 *
 * <p>Findings consolidate: a single "Secrets" finding for a URL carries every secret
 * matched in that response as separate evidence rows, rather than raising one finding per
 * match. That is how upstream js-miner ended up behaving after v1.13, and it keeps the
 * findings table readable.
 *
 * @param value           the matched text; always present, and always safe to show as
 *                        plain text in the UI and escaped in reports
 * @param detail          optional extra context, e.g. "entropy 4.31" or "via X-Forwarded-Host"
 * @param responseMarkers byte ranges in the response, for highlighting
 * @param requestMarkers  byte ranges in the request, for highlighting
 */
public record Evidence(String value,
                       String detail,
                       List<MarkerRange> responseMarkers,
                       List<MarkerRange> requestMarkers) {

    public Evidence {
        Objects.requireNonNull(value, "value");
        detail = (detail == null) ? "" : detail;
        responseMarkers = (responseMarkers == null) ? List.of() : List.copyOf(responseMarkers);
        requestMarkers = (requestMarkers == null) ? List.of() : List.copyOf(requestMarkers);
    }

    public static Evidence of(String value) {
        return new Evidence(value, "", List.of(), List.of());
    }

    public static Evidence of(String value, String detail) {
        return new Evidence(value, detail, List.of(), List.of());
    }

    public static Evidence inResponse(String value, String detail, MarkerRange... markers) {
        return new Evidence(value, detail, List.of(markers), List.of());
    }

    /** Truncated for table display, so a minified blob cannot blow up a row. */
    public String summary(int maxLength) {
        String oneLine = value.replaceAll("\\s+", " ").trim();
        return (oneLine.length() <= maxLength)
                ? oneLine
                : oneLine.substring(0, Math.max(0, maxLength - 1)) + "…";
    }
}
