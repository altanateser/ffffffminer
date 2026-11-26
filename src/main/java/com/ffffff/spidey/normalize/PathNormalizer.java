package com.ffffff.spidey.normalize;

import java.util.Locale;
import java.util.Set;

/**
 * Classifies individual path segments by shape.
 *
 * <p>Hand-written character tests rather than regexes, for two reasons: this runs once per
 * segment per request across an entire history and is squarely on the hot path, and shape
 * tests written as character loops cannot backtrack, so there is no ReDoS surface to think
 * about even though the input is attacker-influenced.
 *
 * <p>Shape alone cannot catch every variable segment - {@code /product/red-shoes} looks
 * exactly like a route literal. That gap is closed by the cardinality rule in
 * {@link TemplateBuilder}, which needs the whole corpus and so cannot live here.
 */
public final class PathNormalizer {

    /**
     * Extensions treated as static assets. These are excluded from checklist generation but
     * kept in the corpus, because the JavaScript files are exactly where secrets and
     * undiscovered endpoints live.
     */
    public static final Set<String> STATIC_EXTENSIONS = Set.of(
            "js", "mjs", "cjs", "css", "map",
            "png", "jpg", "jpeg", "gif", "svg", "ico", "webp", "avif", "bmp", "tiff",
            "woff", "woff2", "ttf", "otf", "eot",
            "mp4", "webm", "ogg", "mp3", "wav", "avi", "mov",
            "pdf", "zip", "gz", "tar", "rar", "7z");

    private PathNormalizer() {
    }

    /** True when the last segment carries a static-asset extension. */
    public static boolean isStaticPath(String path) {
        int slash = path.lastIndexOf('/');
        String last = slash < 0 ? path : path.substring(slash + 1);
        int dot = last.lastIndexOf('.');
        if (dot < 0 || dot == last.length() - 1) {
            return false;
        }
        return STATIC_EXTENSIONS.contains(last.substring(dot + 1).toLowerCase(Locale.ROOT));
    }

    /** Splits a path into segments, dropping the empty ones from leading and repeated slashes. */
    public static String[] segments(String path) {
        String trimmed = path;
        int q = trimmed.indexOf('?');
        if (q >= 0) {
            trimmed = trimmed.substring(0, q);
        }
        return java.util.Arrays.stream(trimmed.split("/"))
                .filter(s -> !s.isEmpty())
                .toArray(String[]::new);
    }

    /**
     * Classifies one segment by shape.
     *
     * <p>Never returns {@link SegmentShape#SLUG} - that verdict requires corpus-wide
     * cardinality and is applied later.
     */
    public static SegmentShape classify(String segment) {
        if (segment == null || segment.isEmpty()) {
            return SegmentShape.LITERAL;
        }

        // A segment with a file extension is a resource name, not an identifier, even when
        // the stem is numeric: /2024.html is a page, not an object reference.
        String core = segment;
        int dot = segment.lastIndexOf('.');
        if (dot > 0) {
            String ext = segment.substring(dot + 1).toLowerCase(Locale.ROOT);
            if (isAlpha(ext) && ext.length() <= 5) {
                core = segment.substring(0, dot);
                // Only a bare numeric stem still reads as an id (/invoice/4471.pdf).
                return isAllDigits(core) ? SegmentShape.NUMERIC : SegmentShape.LITERAL;
            }
        }

        if (isAllDigits(core)) {
            return SegmentShape.NUMERIC;
        }
        if (isUuid(core)) {
            return SegmentShape.UUID;
        }
        if (isIsoDate(core)) {
            return SegmentShape.DATE;
        }
        if (isHex(core)) {
            int len = core.length();
            if (len == 24) {
                return SegmentShape.OBJECT_ID;
            }
            if (len == 32 || len == 40 || len == 64) {
                return SegmentShape.HASH;
            }
        }
        if (isOpaqueToken(core)) {
            return SegmentShape.TOKEN;
        }
        return SegmentShape.LITERAL;
    }

    // ------------------------------------------------------------------ shape tests

    private static boolean isAllDigits(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean isAlpha(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if ((c < 'a' || c > 'z') && (c < 'A' || c > 'Z')) {
                return false;
            }
        }
        return true;
    }

    private static boolean isHex(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!hex) {
                return false;
            }
        }
        return true;
    }

    private static boolean isUuid(String s) {
        if (s.length() != 36) {
            return false;
        }
        for (int i = 0; i < 36; i++) {
            char c = s.charAt(i);
            if (i == 8 || i == 13 || i == 18 || i == 23) {
                if (c != '-') {
                    return false;
                }
            } else {
                boolean hex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
                if (!hex) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isIsoDate(String s) {
        if (s.length() != 10 || s.charAt(4) != '-' || s.charAt(7) != '-') {
            return false;
        }
        return isAllDigits(s.substring(0, 4))
                && isAllDigits(s.substring(5, 7))
                && isAllDigits(s.substring(8, 10));
    }

    /**
     * A long opaque identifier: base64url or similar, with enough mixing of digits and
     * letters that it cannot plausibly be a hand-written route name.
     *
     * <p>The transition count is what separates {@code aG9sbG93MjAyNA} from
     * {@code password-reset}. Real route literals are words; encoded values interleave
     * character classes. Sixteen characters is the floor because shorter mixed strings are
     * routinely legitimate route names ({@code oauth2}, {@code v2beta}).
     */
    private static boolean isOpaqueToken(String s) {
        if (s.length() < 16) {
            return false;
        }
        int digits = 0;
        int letters = 0;
        int transitions = 0;
        boolean prevDigit = false;
        boolean first = true;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean isDigit = c >= '0' && c <= '9';
            boolean isLetter = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (!isDigit && !isLetter && c != '-' && c != '_' && c != '=' && c != '+' && c != '/') {
                return false;
            }
            if (isDigit) {
                digits++;
            }
            if (isLetter) {
                letters++;
            }
            if ((isDigit || isLetter) && !first && isDigit != prevDigit) {
                transitions++;
            }
            if (isDigit || isLetter) {
                prevDigit = isDigit;
                first = false;
            }
        }
        return digits > 0 && letters > 0 && transitions >= 2;
    }
}
