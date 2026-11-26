package com.ffffff.miner.js.endpoints;

import java.util.Locale;
import java.util.Set;

/**
 * Decides whether an extracted string is plausibly an endpoint.
 *
 * <p>This is where the actual engineering in endpoint extraction lives. Widening the
 * patterns is easy; the reason upstream js-miner only matched {@code .get("...")} is that
 * anything broader drowns in noise. {@code "application/json"} contains a slash and is
 * the single most common false positive, followed by dates, regex fragments, asset paths
 * and MIME types.
 */
public final class EndpointFilter {

    private static final Set<String> MIME_PREFIXES = Set.of(
            "application/", "text/", "image/", "audio/", "video/", "multipart/",
            "font/", "model/", "message/", "x-shader/");

    private static final Set<String> ASSET_EXTENSIONS = Set.of(
            "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "bmp",
            "css", "scss", "less", "woff", "woff2", "ttf", "eot", "otf",
            "mp4", "webm", "mp3", "wav", "ogg", "pdf", "zip", "gz", "map");

    private static final Set<String> REJECT_EXACT = Set.of(
            "/", "//", "*", "*/*", "./", "../", "n/a", "and/or", "utf-8", "utf8");

    private EndpointFilter() {
    }

    /** @param maxLength longest acceptable endpoint; anything longer is a blob, not a path */
    public static boolean isPlausible(String candidate, boolean includeAssets, int maxLength) {
        if (candidate == null) {
            return false;
        }
        String value = candidate.trim();
        if (value.length() < 2 || value.length() > maxLength) {
            return false;
        }
        if (REJECT_EXACT.contains(value.toLowerCase(Locale.ROOT))) {
            return false;
        }
        // An endpoint has a path separator. Without this every string literal qualifies.
        if (value.indexOf('/') < 0) {
            return false;
        }
        // Markup means we grabbed a chunk of HTML, not a URL.
        if (value.indexOf('<') >= 0 || value.indexOf('>') >= 0) {
            return false;
        }
        if (value.indexOf('\n') >= 0 || value.indexOf('\r') >= 0 || value.indexOf('\t') >= 0) {
            return false;
        }

        String lower = value.toLowerCase(Locale.ROOT);
        for (String prefix : MIME_PREFIXES) {
            if (lower.startsWith(prefix)) {
                return false;
            }
        }
        if (looksLikeDate(value) || looksLikeRegex(value) || looksLikeVersionRange(lower)) {
            return false;
        }
        if (!includeAssets && ASSET_EXTENSIONS.contains(extensionOf(lower))) {
            return false;
        }
        // Mostly punctuation means it is a fragment of code, not a path.
        return urlCharRatio(value) >= 0.6;
    }

    /**
     * Normalises a template literal so equivalent endpoints deduplicate.
     *
     * <p>{@code /api/users/${id}} and {@code /api/users/${userId}} are one endpoint, and
     * without this they would be two findings.
     */
    public static String normalise(String candidate) {
        String value = candidate.trim();
        value = value.replaceAll("\\$\\{[^}]*}", "{PARAM}");
        value = value.replaceAll("\\{\\{[^}]*}}", "{PARAM}");
        value = value.replaceAll("\\+\\s*[A-Za-z_$][A-Za-z0-9_$.]*\\s*\\+", "{PARAM}");
        // Collapse a trailing concatenation artefact such as "/api/users/" + id
        value = value.replaceAll("[\"'`]\\s*\\+.*$", "");
        return value;
    }

    private static boolean looksLikeDate(String value) {
        // 2024/01/02 and 01/02/2024
        return value.matches("\\d{4}/\\d{1,2}/\\d{1,2}.*") || value.matches("\\d{1,2}/\\d{1,2}/\\d{4}.*");
    }

    private static boolean looksLikeRegex(String value) {
        // Character classes and quantifiers next to slashes are regex fragments.
        return value.contains("\\/") || value.contains("[^") || value.contains("(?:")
                || value.contains(".*") || value.contains("\\d") || value.contains("\\w")
                || value.contains("\\s");
    }

    private static boolean looksLikeVersionRange(String lower) {
        // npm-style ranges such as ">=1.2.0 <2/3" occasionally slip through.
        return lower.startsWith(">=") || lower.startsWith("<=") || lower.startsWith("^")
                || lower.startsWith("~");
    }

    private static String extensionOf(String lower) {
        int query = lower.indexOf('?');
        String path = (query < 0) ? lower : lower.substring(0, query);
        int slash = path.lastIndexOf('/');
        String name = (slash < 0) ? path : path.substring(slash + 1);
        int dot = name.lastIndexOf('.');
        return (dot < 0) ? "" : name.substring(dot + 1);
    }

    private static double urlCharRatio(String value) {
        int good = 0;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (Character.isLetterOrDigit(c) || c == '/' || c == '-' || c == '_' || c == '.'
                    || c == '?' || c == '=' || c == '&' || c == '{' || c == '}' || c == ':'
                    || c == '%' || c == '~' || c == '+' || c == '@') {
                good++;
            }
        }
        return (double) good / value.length();
    }
}
