package com.ffffff.spidey.probe;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Compares a payload response against the baseline, and says what changed.
 *
 * <p>Hand-rolled rather than using Burp's response-variations analyser, for one reason that
 * matters here: this has to work on Community, and it has to be unit-testable without Burp.
 * The comparison is deliberately coarse - status class, length band, and a short list of
 * markers - because the job is to draw a tester's eye to the two rows worth opening, not to
 * decide anything on their behalf.
 */
public final class ResponseDiff {

    /** Length change, as a fraction of baseline, before it counts as different. */
    private static final double LENGTH_TOLERANCE = 0.05;

    /** Strings whose appearance in a response is worth flagging by itself. */
    private static final List<String> MARKERS = List.of(
            "sql syntax", "sqlstate", "ora-0", "psql:", "mysql_fetch", "unclosed quotation",
            "stack trace", "traceback (most recent call last)", "exception in thread",
            "root:x:0:0", "[boot loader]", "no such file or directory",
            "<?php", "#!/bin/", "warning: include",
            "java.lang.", "system.data.sqlclient", "microsoft ole db",
            "access denied", "permission denied", "forbidden");

    public record Verdict(boolean interesting, String summary, List<String> reasons) {

        public Verdict {
            reasons = reasons == null ? List.of() : List.copyOf(reasons);
        }
    }

    private ResponseDiff() {
    }

    /**
     * Compares one response against the baseline.
     *
     * @param baselineStatus  status of the unmodified request
     * @param baselineLength  body length of the unmodified request
     * @param baselineBody    body head of the unmodified request
     */
    public static Verdict compare(int baselineStatus, int baselineLength, String baselineBody,
                                  int status, int length, String body, long baselineMillis, long millis) {
        return compare(baselineStatus, baselineLength, baselineBody, status, length, body,
                baselineMillis, millis, "", "", "");
    }

    /**
     * Compares one response against the baseline, including where it redirects and whether the
     * inserted payload came back verbatim.
     *
     * <p>Both are signals the status-and-length comparison cannot see. An open redirect returns
     * the same 302 and the same empty body as the baseline; only the {@code Location} differs. A
     * reflected payload often changes the length by less than the tolerance.
     */
    public static Verdict compare(int baselineStatus, int baselineLength, String baselineBody,
                                  int status, int length, String body, long baselineMillis, long millis,
                                  String baselineLocation, String location, String payload) {
        List<String> reasons = new ArrayList<>();

        String offSite = offSiteHost(location);
        if (offSite != null && !offSite.equals(offSiteHost(baselineLocation))) {
            reasons.add("redirects off-site to " + offSite);
        }
        if (payload != null && payload.length() >= 4 && body != null && body.contains(payload)
                && (baselineBody == null || !baselineBody.contains(payload))) {
            reasons.add("payload reflected unencoded");
        }

        if (status != baselineStatus) {
            reasons.add("status " + baselineStatus + " → " + status);
        }
        if (baselineLength > 0) {
            double delta = Math.abs(length - baselineLength) / (double) baselineLength;
            if (delta > LENGTH_TOLERANCE) {
                reasons.add("length " + baselineLength + " → " + length);
            }
        } else if (length > 0) {
            reasons.add("length 0 → " + length);
        }

        String lowerBody = body == null ? "" : body.toLowerCase(Locale.ROOT);
        String lowerBaseline = baselineBody == null ? "" : baselineBody.toLowerCase(Locale.ROOT);
        for (String marker : MARKERS) {
            // Only markers that are new. A site that always says "access denied" is not
            // telling us anything by saying it again.
            if (lowerBody.contains(marker) && !lowerBaseline.contains(marker)) {
                reasons.add("response now contains \"" + marker + "\"");
            }
        }

        // A large timing swing is the only signal a blind injection ever gives.
        if (baselineMillis > 0 && millis > baselineMillis * 3 && millis - baselineMillis > 2000) {
            reasons.add("took " + millis + " ms against a " + baselineMillis + " ms baseline");
        }

        if (reasons.isEmpty()) {
            return new Verdict(false, "same as baseline", List.of());
        }
        return new Verdict(true, String.join("; ", reasons), reasons);
    }

    /**
     * The host a {@code Location} sends the browser to, or null for a same-site redirect.
     *
     * <p>Browsers treat {@code //host} and {@code /\host} as protocol-relative, which is exactly
     * how redirect filters that only check for a leading slash are bypassed, so both count.
     */
    public static String offSiteHost(String location) {
        if (location == null || location.isBlank()) {
            return null;
        }
        String l = location.strip();
        String rest;
        if (l.startsWith("//") || l.startsWith("/\\") || l.startsWith("\\")) {
            int start = 0;
            while (start < l.length() && (l.charAt(start) == '/' || l.charAt(start) == '\\')) {
                start++;
            }
            rest = l.substring(start);
        } else {
            int scheme = l.indexOf("://");
            if (scheme <= 0 || l.substring(0, scheme).contains("/")) {
                return null;
            }
            rest = l.substring(scheme + 3);
        }
        int end = rest.length();
        for (char c : new char[]{'/', '?', '#', '\\'}) {
            int at = rest.indexOf(c);
            if (at >= 0 && at < end) {
                end = at;
            }
        }
        String host = rest.substring(0, end);
        int userinfo = host.lastIndexOf('@');
        if (userinfo >= 0) {
            host = host.substring(userinfo + 1);
        }
        return host.isEmpty() ? null : host.toLowerCase(Locale.ROOT);
    }
}
