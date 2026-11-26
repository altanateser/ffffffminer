package com.ffffff.miner.param.insertion;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.ArrayList;
import java.util.List;

/**
 * Places a batch of guessed parameter names into a request.
 *
 * <p>The entire technique depends on carrying many names in one request, so this is
 * built for exactly that. Every implementation materialises the whole batch in a single
 * pass and applies it with one Montoya call.
 *
 * <p>That constraint is not cosmetic. {@code HttpRequest} is immutable, so the obvious
 * loop - {@code request = request.withAddedHeader(...)} per name - copies the entire
 * request for every name added. At the bucket sizes this engine uses that is quadratic
 * over megabytes, and it dominates the runtime long before the network does.
 */
public interface InsertionPoint {

    ParamType type();

    /**
     * Returns {@code base} carrying every name in {@code names}.
     *
     * @param value the value assigned to each name, typically the attack canary
     */
    HttpRequest inject(HttpRequest base, List<String> names, String value);

    /** Upper bound on names per request, beyond which the target rejects the request. */
    int capacity();

    /**
     * Practical wire-size limit for this insertion point, in bytes.
     *
     * <p>Counting names is not enough. A batch of 4,096 query parameters is an ~88&nbsp;KB
     * URL, and every common server rejects or truncates far below that - nginx and
     * Cloudflare at 8&nbsp;KB, Apache at 8&nbsp;KB, IIS at 16&nbsp;KB.
     *
     * <p>Truncation is the dangerous case. A rejected request is visible; a silently
     * truncated one returns a response that matches the baseline, so the engine concludes
     * the names it never actually sent are all absent. That produces a clean "0 found" on
     * a target that does have hidden parameters.
     */
    int maxRequestBytes();

    static InsertionPoint forType(ParamType type) {
        return switch (type) {
            case QUERY -> new QueryInsertionPoint();
            case BODY_FORM -> new FormBodyInsertionPoint();
            case BODY_JSON -> new JsonBodyInsertionPoint();
            case COOKIE -> new CookieInsertionPoint();
            case HEADER -> new HeaderInsertionPoint();
        };
    }

    /** Percent-encodes the characters that would otherwise break out of a name or value. */
    static String encode(String raw) {
        StringBuilder out = new StringBuilder(raw.length() + 8);
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            boolean safe = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
            if (safe) {
                out.append(c);
            } else {
                out.append('%').append(String.format("%02X", (int) c));
            }
        }
        return out.toString();
    }

    /** Query and form bodies share their encoding, so they share this. */
    static String buildPairs(List<String> names, String value, String separator) {
        String encodedValue = encode(value);
        // Pre-sized: at 65 536 names the resizing alone is measurable.
        StringBuilder out = new StringBuilder(names.size() * 24);
        for (int i = 0; i < names.size(); i++) {
            if (i > 0) {
                out.append(separator);
            }
            out.append(encode(names.get(i))).append('=').append(encodedValue);
        }
        return out.toString();
    }

    /** Appends query parameters to an existing path, preserving what is already there. */
    final class QueryInsertionPoint implements InsertionPoint {
        @Override
        public ParamType type() {
            return ParamType.QUERY;
        }

        @Override
        public HttpRequest inject(HttpRequest base, List<String> names, String value) {
            String path = base.path();
            String pairs = buildPairs(names, value, "&");
            String separator = (path.indexOf('?') >= 0) ? "&" : "?";
            return base.withPath(path + separator + pairs);
        }

        @Override
        public int capacity() {
            return 65_536;
        }

        @Override
        public int maxRequestBytes() {
            // Under the 8 KB that nginx, Apache and Cloudflare all enforce.
            return 6_000;
        }
    }

    /** Appends form-encoded parameters to the body, switching method if needed. */
    final class FormBodyInsertionPoint implements InsertionPoint {
        @Override
        public ParamType type() {
            return ParamType.BODY_FORM;
        }

        @Override
        public HttpRequest inject(HttpRequest base, List<String> names, String value) {
            String body = base.bodyToString();
            String pairs = buildPairs(names, value, "&");
            String merged = body.isEmpty() ? pairs : body + "&" + pairs;

            HttpRequest request = base.withBody(merged);
            if (base.header("Content-Type") == null) {
                request = request.withAddedHeader(
                        HttpHeader.httpHeader("Content-Type", "application/x-www-form-urlencoded"));
            }
            return request;
        }

        @Override
        public int capacity() {
            return 65_536;
        }

        @Override
        public int maxRequestBytes() {
            // Bodies are far less constrained than URLs, but not unlimited.
            return 2_000_000;
        }
    }

    /** Adds keys to a JSON body, or creates one. */
    final class JsonBodyInsertionPoint implements InsertionPoint {
        @Override
        public ParamType type() {
            return ParamType.BODY_JSON;
        }

        @Override
        public HttpRequest inject(HttpRequest base, List<String> names, String value) {
            String body = base.bodyToString().trim();
            StringBuilder keys = new StringBuilder(names.size() * 24);
            for (int i = 0; i < names.size(); i++) {
                if (i > 0) {
                    keys.append(',');
                }
                keys.append('"').append(escapeJson(names.get(i))).append("\":\"")
                        .append(escapeJson(value)).append('"');
            }

            String merged;
            if (body.startsWith("{") && body.endsWith("}")) {
                String inner = body.substring(1, body.length() - 1).trim();
                merged = inner.isEmpty() ? "{" + keys + "}" : "{" + inner + "," + keys + "}";
            } else {
                merged = "{" + keys + "}";
            }

            HttpRequest request = base.withBody(merged);
            if (base.header("Content-Type") == null) {
                request = request.withAddedHeader(
                        HttpHeader.httpHeader("Content-Type", "application/json"));
            }
            return request;
        }

        @Override
        public int capacity() {
            return 65_536;
        }

        @Override
        public int maxRequestBytes() {
            return 2_000_000;
        }

        private static String escapeJson(String raw) {
            StringBuilder out = new StringBuilder(raw.length() + 4);
            for (int i = 0; i < raw.length(); i++) {
                char c = raw.charAt(i);
                switch (c) {
                    case '"' -> out.append("\\\"");
                    case '\\' -> out.append("\\\\");
                    case '\n' -> out.append("\\n");
                    case '\r' -> out.append("\\r");
                    case '\t' -> out.append("\\t");
                    default -> {
                        if (c < 0x20) {
                            out.append(String.format("\\u%04x", (int) c));
                        } else {
                            out.append(c);
                        }
                    }
                }
            }
            return out.toString();
        }
    }

    /** Merges guessed cookies into the single Cookie header. */
    final class CookieInsertionPoint implements InsertionPoint {
        @Override
        public ParamType type() {
            return ParamType.COOKIE;
        }

        @Override
        public HttpRequest inject(HttpRequest base, List<String> names, String value) {
            HttpHeader existing = base.header("Cookie");
            String pairs = buildPairs(names, value, "; ");
            String merged = (existing == null || existing.value().isBlank())
                    ? pairs
                    : existing.value() + "; " + pairs;
            return base.withUpdatedHeader("Cookie", merged);
        }

        @Override
        public int capacity() {
            return 4_096;
        }

        @Override
        public int maxRequestBytes() {
            // A single Cookie header over ~8 KB is commonly rejected outright.
            return 6_000;
        }
    }

    /** Adds one header per guessed name, in a single call. */
    final class HeaderInsertionPoint implements InsertionPoint {
        @Override
        public ParamType type() {
            return ParamType.HEADER;
        }

        @Override
        public HttpRequest inject(HttpRequest base, List<String> names, String value) {
            List<HttpHeader> headers = new ArrayList<>(names.size());
            for (String name : names) {
                // A header name cannot contain a colon, CR or LF. Anything that does is a
                // request-splitting payload rather than a name, so it is dropped rather
                // than escaped.
                if (isValidHeaderName(name)) {
                    headers.add(HttpHeader.httpHeader(name, value));
                }
            }
            // One call: withAddedHeader per name would copy the whole request per name.
            return headers.isEmpty() ? base : base.withAddedHeaders(headers);
        }

        @Override
        public int capacity() {
            // Most servers cap total header count around 100.
            return 512;
        }

        @Override
        public int maxRequestBytes() {
            return 6_000;
        }

        static boolean isValidHeaderName(String name) {
            if (name == null || name.isEmpty()) {
                return false;
            }
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (c <= 0x20 || c >= 0x7f || c == ':' || c == '(' || c == ')' || c == ','
                        || c == '<' || c == '>' || c == '@' || c == ';' || c == '\\'
                        || c == '"' || c == '/' || c == '[' || c == ']' || c == '?'
                        || c == '=' || c == '{' || c == '}') {
                    return false;
                }
            }
            return true;
        }
    }
}
