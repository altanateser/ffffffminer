package com.ffffff.spidey.normalize;

import com.ffffff.miner.core.Json;
import com.ffffff.spidey.model.HttpExchange;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Pulls parameter <em>names</em> out of every insertion point a request offers.
 *
 * <p>Names only. A parameter called {@code is_admin} or {@code redirect_uri} is itself the
 * finding; the value it happened to carry on one request is session-specific noise. Keeping
 * names and dropping values is what lets a template stay small enough to hold a whole
 * engagement in one LLM context window.
 *
 * <p>JSON bodies are flattened to dotted paths with {@code []} marking array traversal, so
 * {@code {"user":{"roles":[{"name":"x"}]}}} yields {@code user.roles[].name}. Arrays
 * collapse rather than index because {@code items[0].price} and {@code items[1].price} are
 * one parameter for testing purposes.
 */
public final class ParamExtractor {

    /** Depth cap. Guards against a pathological nesting depth in a hostile body. */
    private static final int MAX_DEPTH = 12;

    /** Cap on distinct JSON paths per body. A large document should not dominate a template. */
    private static final int MAX_PATHS = 200;

    private ParamExtractor() {
    }

    public static Set<String> queryParams(String query) {
        Set<String> names = new LinkedHashSet<>();
        if (query == null || query.isEmpty()) {
            return names;
        }
        for (String pair : query.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String name = eq < 0 ? pair : pair.substring(0, eq);
            if (!name.isEmpty()) {
                names.add(urlDecode(name));
            }
        }
        return names;
    }

    /**
     * Body parameter names, dispatched on Content-Type.
     *
     * <p>JSON paths are returned separately by {@link #jsonPaths}; this handles the
     * form-encoded and multipart cases, which are flat.
     */
    public static Set<String> bodyParams(HttpExchange exchange) {
        String contentType = exchange.requestContentType().toLowerCase(Locale.ROOT);
        String body = exchange.requestBody();
        if (body.isEmpty()) {
            return Set.of();
        }
        if (contentType.contains("x-www-form-urlencoded")) {
            return queryParams(body);
        }
        if (contentType.contains("multipart/form-data")) {
            return multipartParts(body);
        }
        return Set.of();
    }

    /**
     * Part names from a multipart body.
     *
     * <p>Parsed by scanning Content-Disposition lines rather than by splitting on the
     * boundary. The boundary in the header can be quoted, can be absent, and can disagree
     * with the body when the request was hand-edited - all of which are normal in a
     * pentest, and none of which should cost us the part names.
     */
    public static Set<String> multipartParts(String body) {
        Set<String> names = new LinkedHashSet<>();
        int from = 0;
        while (true) {
            int idx = indexOfIgnoreCase(body, "content-disposition:", from);
            if (idx < 0) {
                break;
            }
            int lineEnd = body.indexOf('\n', idx);
            String line = lineEnd < 0 ? body.substring(idx) : body.substring(idx, lineEnd);
            String name = attribute(line, "name");
            if (name != null && !name.isEmpty()) {
                names.add(name);
            }
            from = lineEnd < 0 ? body.length() : lineEnd + 1;
            if (names.size() >= MAX_PATHS) {
                break;
            }
        }
        return names;
    }

    /** True when any part of a multipart body declares a filename, i.e. this is a file upload. */
    public static boolean hasFilePart(String body) {
        int from = 0;
        while (true) {
            int idx = indexOfIgnoreCase(body, "content-disposition:", from);
            if (idx < 0) {
                return false;
            }
            int lineEnd = body.indexOf('\n', idx);
            String line = lineEnd < 0 ? body.substring(idx) : body.substring(idx, lineEnd);
            if (attribute(line, "filename") != null) {
                return true;
            }
            from = lineEnd < 0 ? body.length() : lineEnd + 1;
        }
    }

    /** Extracts a {@code name="value"} or bare {@code name=value} attribute from a header line. */
    private static String attribute(String line, String attr) {
        int idx = indexOfIgnoreCase(line, attr + "=", 0);
        if (idx < 0) {
            return null;
        }
        int start = idx + attr.length() + 1;
        if (start >= line.length()) {
            return null;
        }
        if (line.charAt(start) == '"') {
            int end = line.indexOf('"', start + 1);
            return end < 0 ? null : line.substring(start + 1, end);
        }
        int end = start;
        while (end < line.length() && line.charAt(end) != ';' && line.charAt(end) != '\r') {
            end++;
        }
        return line.substring(start, end).trim();
    }

    /**
     * Flattened JSON paths from a request body, or empty when the body is not JSON or does
     * not parse.
     *
     * <p>A body that fails to parse is not an error worth reporting. Truncation at
     * {@link HttpExchange#BODY_HEAD_LIMIT} guarantees a fraction of large bodies arrive
     * incomplete, and a request that is simply not JSON despite its Content-Type is itself
     * unremarkable.
     */
    public static Set<String> jsonPaths(HttpExchange exchange) {
        String contentType = exchange.requestContentType().toLowerCase(Locale.ROOT);
        boolean looksJson = contentType.contains("json")
                || contentType.contains("+json")
                || startsWithJsonPunctuation(exchange.requestBody());
        if (!looksJson || exchange.requestBody().isEmpty()) {
            return Set.of();
        }
        Set<String> paths = new LinkedHashSet<>();
        try {
            flatten(Json.read(exchange.requestBody()), "", paths, 0);
        } catch (RuntimeException e) {
            // Malformed or truncated JSON. The names we did collect before the failure are
            // still worth keeping; an empty set is a fine outcome otherwise.
        }
        return paths;
    }

    private static boolean startsWithJsonPunctuation(String body) {
        for (int i = 0; i < body.length(); i++) {
            char c = body.charAt(i);
            if (Character.isWhitespace(c)) {
                continue;
            }
            return c == '{' || c == '[';
        }
        return false;
    }

    private static void flatten(Object node, String prefix, Set<String> out, int depth) {
        if (depth > MAX_DEPTH || out.size() >= MAX_PATHS) {
            return;
        }
        switch (node) {
            case Map<?, ?> map -> {
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    String name = String.valueOf(e.getKey());
                    String path = prefix.isEmpty() ? name : prefix + "." + name;
                    out.add(path);
                    flatten(e.getValue(), path, out, depth + 1);
                    if (out.size() >= MAX_PATHS) {
                        return;
                    }
                }
            }
            case List<?> list -> {
                // Collapse the array: every element describes the same parameter.
                if (!list.isEmpty()) {
                    flatten(list.get(0), prefix + "[]", out, depth + 1);
                }
            }
            default -> {
                // Scalar leaf; its path was already recorded by the parent.
            }
        }
    }

    // ------------------------------------------------------------------ helpers

    private static int indexOfIgnoreCase(String haystack, String needle, int from) {
        int limit = haystack.length() - needle.length();
        for (int i = Math.max(0, from); i <= limit; i++) {
            if (haystack.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Percent-decodes a parameter name.
     *
     * <p>Hand-rolled rather than {@code URLDecoder}, which throws on a trailing {@code %}
     * and on invalid escapes. Malformed encoding in a parameter name is a thing testers
     * deliberately do, and it must not cost us the whole request.
     */
    private static String urlDecode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('+') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '+') {
                out.append(' ');
            } else if (c == '%' && i + 2 < s.length()) {
                int hi = Character.digit(s.charAt(i + 1), 16);
                int lo = Character.digit(s.charAt(i + 2), 16);
                if (hi >= 0 && lo >= 0) {
                    out.append((char) ((hi << 4) + lo));
                    i += 2;
                } else {
                    out.append(c);
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }
}
