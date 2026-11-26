package com.ffffff.miner.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Covers js-miner bug #5: classification by file extension alone silently skipped
 * JavaScript served without a {@code .js} path, and anything with a query string.
 */
class ContentClassifierTest {

    private static ContentClassifier.Kind classify(String url) {
        return ContentClassifier.classify(url, null);
    }

    @Test
    @DisplayName("a query string after the extension no longer defeats matching")
    void queryStringDoesNotHideTheExtension() {
        // Upstream compared a path that could still carry a query, so /app.js?v=3 was
        // never recognised as JavaScript.
        assertEquals(ContentClassifier.Kind.JAVASCRIPT, classify("https://x.com/app.js?v=3"));
        assertEquals(ContentClassifier.Kind.JAVASCRIPT, classify("https://x.com/a/b.min.js?a=1&b=2"));
        assertEquals(ContentClassifier.Kind.JSON, classify("https://x.com/c.json?cb=999"));
        assertEquals(ContentClassifier.Kind.SOURCE_MAP, classify("https://x.com/app.js.map?x=1"));
    }

    @Test
    @DisplayName("a fragment does not defeat matching either")
    void fragmentIsIgnored() {
        assertEquals(ContentClassifier.Kind.JAVASCRIPT, classify("https://x.com/app.js#frag"));
    }

    @Test
    @DisplayName("modern JavaScript extensions are recognised")
    void modernExtensions() {
        assertEquals(ContentClassifier.Kind.JAVASCRIPT, classify("https://x.com/a.mjs"));
        assertEquals(ContentClassifier.Kind.JAVASCRIPT, classify("https://x.com/a.cjs"));
        assertEquals(ContentClassifier.Kind.WASM, classify("https://x.com/a.wasm"));
        assertEquals(ContentClassifier.Kind.CSS, classify("https://x.com/a.css"));
    }

    @Test
    @DisplayName("extensionless paths fall through to other signals rather than being dropped")
    void extensionlessFallsThrough() {
        // With no response to inspect this is OTHER, but crucially it is not an error -
        // the header and sniff passes get their turn when a response is present.
        assertEquals(ContentClassifier.Kind.OTHER, classify("https://x.com/api/config"));
        assertEquals(ContentClassifier.Kind.OTHER, classify("https://x.com/bundle"));
    }

    @Test
    @DisplayName("Urls.extension handles the awkward cases")
    void extensionParsing() {
        assertEquals("js", Urls.extension("https://x.com/a.js?q=1"));
        assertEquals("map", Urls.extension("https://x.com/a.js.map"));
        assertEquals("", Urls.extension("https://x.com/noext"));
        assertEquals("", Urls.extension("https://x.com/"));
        assertEquals("", Urls.extension("https://x.com/dir.with.dots/file"));
        assertEquals("js", Urls.extension("https://x.com/UPPER.JS"), "extension match is case-insensitive");
    }

    @Test
    @DisplayName("Urls.path strips query and fragment")
    void pathParsing() {
        assertEquals("/a/b.js", Urls.path("https://x.com/a/b.js?q=1#f"));
        assertEquals("/", Urls.path("https://x.com"));
        assertEquals("/", Urls.path("https://x.com/"));
    }

    @Test
    @DisplayName("authority omits default ports and keeps non-default ones")
    void authorityFormatting() {
        assertEquals("x.com", Urls.authority("x.com", 443, true));
        assertEquals("x.com", Urls.authority("x.com", 80, false));
        assertEquals("x.com:8443", Urls.authority("x.com", 8443, true));
        assertEquals("x.com:8080", Urls.authority("x.com", 8080, false));
    }

    @Test
    @DisplayName("query stripping leaves the rest of the URL intact")
    void withoutQuery() {
        assertEquals("https://x.com/a.js", Urls.withoutQuery("https://x.com/a.js?v=1"));
        assertEquals("https://x.com/a.js", Urls.withoutQuery("https://x.com/a.js#f"));
        assertEquals("https://x.com/a.js", Urls.withoutQuery("https://x.com/a.js?v=1#f"));
        assertEquals("https://x.com/a.js", Urls.withoutQuery("https://x.com/a.js"));
        assertEquals("", Urls.withoutQuery(null));
    }
}
