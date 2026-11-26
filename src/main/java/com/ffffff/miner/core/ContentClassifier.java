package com.ffffff.miner.core;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.MimeType;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.util.Locale;

/**
 * Works out what a response actually contains.
 *
 * <p>Replaces js-miner's {@code url.getPath().endsWith("." + ext)}, which had three
 * separate problems: it missed JavaScript served from an extensionless path such as
 * {@code /api/config} or {@code /bundle}; it compared against a value that could still
 * carry a query string, so {@code /app.js?v=3} never matched; and it consulted no
 * Content-Type at all.
 *
 * <p>Classification is the union of four signals, cheapest first, stopping as soon as one
 * is decisive: path extension, the raw {@code Content-Type} string, Burp's own MIME
 * detection, and finally a bounded content sniff. The sniff only looks at a few KB - the
 * whole point of this class is to be cheap enough to run on every proxied response.
 */
public final class ContentClassifier {

    /** Content kinds the analysers care about. */
    public enum Kind {
        JAVASCRIPT,
        JSON,
        CSS,
        HTML,
        SOURCE_MAP,
        WASM,
        OTHER
    }

    /** How many bytes the sniffer inspects. Beyond this it is guessing anyway. */
    private static final int SNIFF_BYTES = 4096;

    private ContentClassifier() {
    }

    public static boolean matchesAny(HttpRequestResponse message, Kind... kinds) {
        Kind actual = classify(message);
        for (Kind kind : kinds) {
            if (actual == kind) {
                return true;
            }
        }
        return false;
    }

    public static Kind classify(HttpRequestResponse message) {
        String url = "";
        try {
            if (message.request() != null) {
                url = message.request().url();
            }
        } catch (RuntimeException e) {
            // Fall through to content-based signals.
        }
        HttpResponse response;
        try {
            response = message.response();
        } catch (RuntimeException e) {
            response = null;
        }
        return classify(url, response);
    }

    /**
     * Classifies from a URL and a response directly.
     *
     * <p>Public so the passive engine can classify a {@code HttpResponseReceived} on
     * Burp's own thread, before deciding whether the response is worth queueing at all.
     */
    public static Kind classify(String url, HttpResponse response) {
        // 1. Extension, taken from the path with the query already stripped.
        Kind byExtension = fromExtension(Urls.extension(url));
        if (byExtension != Kind.OTHER) {
            return byExtension;
        }

        if (response == null) {
            return Kind.OTHER;
        }

        // 2. The raw Content-Type. Burp's MimeType enum flattens the long tail -
        //    application/manifest+json and application/wasm both land on generic values -
        //    so read the header directly before trusting it.
        Kind byHeader = fromContentType(headerValue(response, "Content-Type"));
        if (byHeader != Kind.OTHER) {
            return byHeader;
        }

        // 3. Burp's own detection, stated then inferred.
        Kind byMime = fromMimeType(safeStatedMime(response));
        if (byMime != Kind.OTHER) {
            return byMime;
        }
        byMime = fromMimeType(safeInferredMime(response));
        if (byMime != Kind.OTHER) {
            return byMime;
        }

        // 4. Sniff, but only for responses nothing else identified.
        return sniff(response);
    }

    private static Kind fromExtension(String extension) {
        return switch (extension) {
            case "js", "mjs", "cjs", "jsx", "ts", "tsx" -> Kind.JAVASCRIPT;
            case "json" -> Kind.JSON;
            case "map" -> Kind.SOURCE_MAP;
            case "css" -> Kind.CSS;
            case "html", "htm" -> Kind.HTML;
            case "wasm" -> Kind.WASM;
            default -> Kind.OTHER;
        };
    }

    private static Kind fromContentType(String contentType) {
        if (contentType == null || contentType.isEmpty()) {
            return Kind.OTHER;
        }
        String value = contentType.toLowerCase(Locale.ROOT);
        int semicolon = value.indexOf(';');
        if (semicolon >= 0) {
            value = value.substring(0, semicolon);
        }
        value = value.trim();

        if (value.contains("javascript") || value.equals("application/ecmascript")
                || value.equals("text/ecmascript") || value.equals("application/x-javascript")) {
            return Kind.JAVASCRIPT;
        }
        if (value.equals("application/wasm")) {
            return Kind.WASM;
        }
        // Covers application/json, application/manifest+json, application/ld+json,
        // application/vnd.api+json and the rest of the +json family.
        if (value.equals("application/json") || value.endsWith("+json") || value.equals("text/json")) {
            return Kind.JSON;
        }
        if (value.equals("text/css")) {
            return Kind.CSS;
        }
        if (value.equals("text/html") || value.equals("application/xhtml+xml")) {
            return Kind.HTML;
        }
        return Kind.OTHER;
    }

    private static Kind fromMimeType(MimeType mimeType) {
        if (mimeType == null) {
            return Kind.OTHER;
        }
        return switch (mimeType) {
            case SCRIPT -> Kind.JAVASCRIPT;
            case JSON -> Kind.JSON;
            case CSS -> Kind.CSS;
            case HTML -> Kind.HTML;
            default -> Kind.OTHER;
        };
    }

    /**
     * Last-resort content inspection, bounded to the first few KB.
     *
     * <p>Only reached for responses that carry no useful extension and no useful
     * Content-Type - which in practice means API-served configuration and bundles behind
     * a misconfigured server, exactly the ones upstream dropped.
     */
    private static Kind sniff(HttpResponse response) {
        byte[] body;
        try {
            body = response.body().getBytes();
        } catch (RuntimeException e) {
            return Kind.OTHER;
        }
        if (body.length == 0) {
            return Kind.OTHER;
        }

        // WebAssembly has a fixed 4-byte magic number: \0asm
        if (body.length >= 4 && body[0] == 0x00 && body[1] == 0x61 && body[2] == 0x73 && body[3] == 0x6d) {
            return Kind.WASM;
        }

        String head = ScanBody.of(body).prefix(SNIFF_BYTES);
        String trimmed = head.stripLeading();
        if (trimmed.isEmpty()) {
            return Kind.OTHER;
        }

        char first = trimmed.charAt(0);
        if (first == '{' || first == '[') {
            // A source map is JSON, but a specific enough shape to name.
            if (trimmed.contains("\"mappings\"") && trimmed.contains("\"sources\"")) {
                return Kind.SOURCE_MAP;
            }
            return Kind.JSON;
        }
        if (first == '<') {
            String lower = trimmed.toLowerCase(Locale.ROOT);
            if (lower.startsWith("<!doctype html") || lower.startsWith("<html") || lower.contains("<head")) {
                return Kind.HTML;
            }
            return Kind.OTHER;
        }
        if (looksLikeJavaScript(trimmed)) {
            return Kind.JAVASCRIPT;
        }
        return Kind.OTHER;
    }

    private static boolean looksLikeJavaScript(String head) {
        // Deliberately conservative: these markers are common in real bundles and rare in
        // prose. A false JAVASCRIPT classification costs a wasted analysis pass, so the
        // bar is "two independent hints", not one.
        int hits = 0;
        for (String marker : new String[]{
                "function", "=>", "var ", "const ", "let ", "return ",
                "require(", "import ", "export ", "typeof ", "prototype",
                "webpackJsonp", "__webpack_require__", "self.__next_f", "module.exports"}) {
            if (head.contains(marker)) {
                hits++;
                if (hits >= 2) {
                    return true;
                }
            }
        }
        // A minified bundle very often starts with one of these exact forms.
        return head.startsWith("!function") || head.startsWith("(function")
                || head.startsWith("(()=>") || head.startsWith("\"use strict\"");
    }

    private static String headerValue(HttpResponse response, String name) {
        try {
            var header = response.header(name);
            return (header == null) ? null : header.value();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static MimeType safeStatedMime(HttpResponse response) {
        try {
            return response.statedMimeType();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static MimeType safeInferredMime(HttpResponse response) {
        try {
            return response.inferredMimeType();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
