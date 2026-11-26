package com.ffffff.spidey.model;

import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;

/**
 * One request/response pair, flattened into a form the detection engine can work on
 * without Burp present.
 *
 * <p>Three deliberate choices here, each of which exists to survive a 50,000-entry history:
 *
 * <ul>
 *   <li><b>Bodies are {@code String}, decoded ISO-8859-1.</b> That mapping is lossless and
 *       byte-for-char, so a match offset in the string is also the byte offset in the wire
 *       message - evidence markers line up with what Burp will highlight, and no charset
 *       guessing is needed before scanning. Text detectors get to work on text; genuinely
 *       binary bodies are classified static and never scanned.
 *   <li><b>Bodies are truncated at capture time</b> ({@link #BODY_HEAD_LIMIT}). Retaining
 *       whole responses for a large history is around a gigabyte and will take Burp's heap
 *       with it. Detectors that need more than the head are the exception and can re-fetch
 *       through {@code burpRef}.
 *   <li><b>Equality is by {@code id} alone.</b> These live in sets and maps keyed by
 *       identity, and deep-comparing header lists on every lookup is wasted work.
 * </ul>
 */
public record HttpExchange(
        String id,
        Source source,
        Instant time,
        boolean inScope,
        String method,
        String host,
        int port,
        boolean tls,
        String path,
        String query,
        List<Header> requestHeaders,
        String requestBody,
        String requestContentType,
        int status,
        List<Header> responseHeaders,
        String responseBody,
        String responseContentType,
        long responseTimeMs,
        int responseLength,
        String burpRef) {

    /** Bytes of each body retained. Enough for a JSON payload or a bundle's banner. */
    public static final int BODY_HEAD_LIMIT = 64 * 1024;

    public HttpExchange {
        Objects.requireNonNull(id, "id");
        method = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        host = host == null ? "" : host.toLowerCase(Locale.ROOT);
        path = path == null || path.isEmpty() ? "/" : path;
        query = query == null ? "" : query;
        requestHeaders = requestHeaders == null ? List.of() : List.copyOf(requestHeaders);
        responseHeaders = responseHeaders == null ? List.of() : List.copyOf(responseHeaders);
        requestBody = requestBody == null ? "" : requestBody;
        responseBody = responseBody == null ? "" : responseBody;
        requestContentType = requestContentType == null ? "" : requestContentType;
        responseContentType = responseContentType == null ? "" : responseContentType;
        source = source == null ? Source.PROXY : source;
    }

    // ------------------------------------------------------------------ lookups

    public Optional<String> requestHeader(String name) {
        return headerValue(requestHeaders, name);
    }

    public Optional<String> responseHeader(String name) {
        return headerValue(responseHeaders, name);
    }

    /**
     * Every value of a header, in order.
     *
     * <p>Headers like {@code Set-Cookie} legitimately repeat, and checking only the first one
     * misses every cookie after it - usually including the session cookie.
     */
    public List<String> requestHeaderValues(String name) {
        return headerValues(requestHeaders, name);
    }

    public List<String> responseHeaderValues(String name) {
        return headerValues(responseHeaders, name);
    }

    private static List<String> headerValues(List<Header> headers, String name) {
        List<String> out = new java.util.ArrayList<>();
        for (Header h : headers) {
            if (h.is(name)) {
                out.add(h.value());
            }
        }
        return out;
    }

    private static Optional<String> headerValue(List<Header> headers, String name) {
        for (Header h : headers) {
            if (h.is(name)) {
                return Optional.of(h.value());
            }
        }
        return Optional.empty();
    }

    public boolean hasRequestHeader(String name) {
        return requestHeader(name).isPresent();
    }

    public boolean hasResponseHeader(String name) {
        return responseHeader(name).isPresent();
    }

    /** Scheme-correct origin, used as the sitemap grouping key and for probe construction. */
    public String origin() {
        boolean defaultPort = (tls && port == 443) || (!tls && port == 80);
        return (tls ? "https://" : "http://") + host + (defaultPort ? "" : ":" + port);
    }

    public String url() {
        return origin() + path + (query.isEmpty() ? "" : "?" + query);
    }

    /** Path plus query, the form most match rules want. */
    public String pathAndQuery() {
        return query.isEmpty() ? path : path + "?" + query;
    }

    /** Lower-cased file extension of the last path segment, or empty. */
    public String fileExtension() {
        int slash = path.lastIndexOf('/');
        String last = slash < 0 ? path : path.substring(slash + 1);
        int dot = last.lastIndexOf('.');
        if (dot < 0 || dot == last.length() - 1) {
            return "";
        }
        return last.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    /** True when the request carried credentials of any recognised kind. */
    public boolean authenticated() {
        return hasRequestHeader("Authorization")
                || hasRequestHeader("Cookie")
                || hasRequestHeader("X-Api-Key")
                || hasRequestHeader("X-Auth-Token");
    }

    /** Methods that can change server state, and therefore deserve CSRF and authz scrutiny. */
    public boolean stateChanging() {
        return switch (method) {
            case "POST", "PUT", "PATCH", "DELETE" -> true;
            default -> false;
        };
    }

    public boolean hasResponse() {
        return status > 0;
    }

    /**
     * The same exchange without its response body, keeping the recorded length.
     *
     * <p>Everything aggregate - status, headers, content type, size - survives, which is all a
     * non-exemplar request contributes to its endpoint.
     */
    public HttpExchange withoutResponseBody() {
        if (responseBody.isEmpty()) {
            return this;
        }
        return new HttpExchange(id, source, time, inScope, method, host, port, tls, path, query,
                requestHeaders, requestBody, requestContentType, status, responseHeaders, "",
                responseContentType, responseTimeMs, responseLength, burpRef);
    }
}
