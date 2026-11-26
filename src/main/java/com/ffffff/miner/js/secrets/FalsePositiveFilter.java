package com.ffffff.miner.js.secrets;

import java.util.Locale;
import java.util.Set;

/**
 * Rejects keyword-tier matches that are obviously not credentials.
 *
 * <p>Only applied to the heuristic tier. A structural match already proved itself by
 * carrying a provider's prefix, and running these checks against it would throw away real
 * tokens - a GitHub PAT of {@code ghp_000000000000000000000000000000000000} is
 * low-entropy and repetitive, and also completely valid.
 *
 * <p>Upstream rejected only three literal words and anything under five characters. The
 * bulk of real-world noise is placeholders and template syntax, which that misses
 * entirely.
 */
public final class FalsePositiveFilter {

    private static final Set<String> EXACT_REJECTS = Set.of(
            "basic", "bearer", "token", "secret", "password", "passwd", "apikey", "api_key",
            "null", "none", "undefined", "true", "false", "test", "example", "sample",
            "changeme", "placeholder", "your_api_key", "your-api-key", "yourapikey",
            "xxxxxxxx", "todo", "fixme", "dummy", "default", "unset", "redacted", "hidden");

    private static final String[] SUBSTRING_REJECTS = {
            "your_", "your-", "youra", "my_secret", "insert_", "replace_", "example.com",
            "changeme", "placeholder", "dummy", "xxxxx", "<your", "lorem"};

    private FalsePositiveFilter() {
    }

    /**
     * @param minLength shortest acceptable value
     * @return true if the value should be reported
     */
    public static boolean isPlausible(String value, int minLength) {
        if (value == null) {
            return false;
        }
        String trimmed = value.trim();
        if (trimmed.length() < minLength) {
            return false;
        }

        String lower = trimmed.toLowerCase(Locale.ROOT);
        if (EXACT_REJECTS.contains(lower)) {
            return false;
        }
        for (String reject : SUBSTRING_REJECTS) {
            if (lower.contains(reject)) {
                return false;
            }
        }

        // Template and interpolation syntax: the value is computed at runtime, so whatever
        // is in the source is not the credential.
        if (isTemplate(trimmed)) {
            return false;
        }
        // A single repeated character, e.g. "aaaaaaaa" or "00000000".
        if (isRepeatedCharacter(trimmed)) {
            return false;
        }
        // MIME types, paths and URLs are the number one keyword-tier false positive:
        // "content-type": "application/json" matches a naive keyword pattern.
        if (looksLikePathOrMime(lower)) {
            return false;
        }
        // A value made only of separators carries no secret.
        return hasAlphanumericContent(trimmed);
    }

    private static boolean isTemplate(String value) {
        return value.contains("${") || value.contains("{{") || value.contains("<%")
                || value.contains("%s") || value.contains("%(")
                || (value.startsWith("<") && value.endsWith(">"))
                || value.startsWith("process.env") || value.startsWith("import.meta.env");
    }

    private static boolean isRepeatedCharacter(String value) {
        char first = value.charAt(0);
        for (int i = 1; i < value.length(); i++) {
            if (value.charAt(i) != first) {
                return false;
            }
        }
        return true;
    }

    private static boolean looksLikePathOrMime(String lower) {
        if (lower.startsWith("application/") || lower.startsWith("text/")
                || lower.startsWith("image/") || lower.startsWith("multipart/")
                || lower.startsWith("audio/") || lower.startsWith("video/")) {
            return true;
        }
        if (lower.startsWith("http://") || lower.startsWith("https://")
                || lower.startsWith("./") || lower.startsWith("../") || lower.startsWith("/")) {
            return true;
        }
        // Dotted file names such as "index.min.js" or "styles.css".
        return lower.matches("[a-z0-9_\\-]+\\.(js|css|json|html|png|jpg|svg|map|woff2?|ts)");
    }

    private static boolean hasAlphanumericContent(String value) {
        for (int i = 0; i < value.length(); i++) {
            if (Character.isLetterOrDigit(value.charAt(i))) {
                return true;
            }
        }
        return false;
    }
}
