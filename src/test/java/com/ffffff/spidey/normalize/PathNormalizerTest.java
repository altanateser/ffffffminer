package com.ffffff.spidey.normalize;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PathNormalizerTest {

    @ParameterizedTest
    @CsvSource({
            "42,                                     NUMERIC",
            "0,                                      NUMERIC",
            "8821,                                   NUMERIC",
            "3f2504e0-4f89-11d3-9a0c-0305e82c3301,   UUID",
            "3F2504E0-4F89-11D3-9A0C-0305E82C3301,   UUID",
            "507f1f77bcf86cd799439011,               OBJECT_ID",
            "5d41402abc4b2a76b9719d911017c592,       HASH",
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d, HASH",
            "2024-03-17,                             DATE",
            "users,                                  LITERAL",
            "v2,                                     LITERAL",
            "oauth2,                                 LITERAL",
            "password-reset,                         LITERAL",
            "red-shoes,                              LITERAL",
    })
    @DisplayName("segments are classified by shape")
    void classifiesShapes(String segment, SegmentShape expected) {
        assertEquals(expected, PathNormalizer.classify(segment));
    }

    @Test
    @DisplayName("long mixed-class strings read as opaque tokens, short ones do not")
    void opaqueTokens() {
        assertEquals(SegmentShape.TOKEN, PathNormalizer.classify("aG9sbG93MjAyNGFiYw"));
        assertEquals(SegmentShape.TOKEN, PathNormalizer.classify("s3ss10n-t0k3n-v4lue"));
        // Too short to distinguish from a route name.
        assertEquals(SegmentShape.LITERAL, PathNormalizer.classify("v2beta3"));
        // No digits at all: a word, however long.
        assertEquals(SegmentShape.LITERAL, PathNormalizer.classify("verylongroutenamehere"));
    }

    @Test
    @DisplayName("a numeric stem with a file extension is still an object reference")
    void numericWithExtension() {
        // /invoice/4471.pdf is an object reference that happens to name its format.
        assertEquals(SegmentShape.NUMERIC, PathNormalizer.classify("4471.pdf"));
        // A year-named page is indistinguishable from an id by shape alone, and is
        // classified the same way. Collapsing an archive to /{id} is the harmless
        // direction of that ambiguity: they really are one endpoint.
        assertEquals(SegmentShape.NUMERIC, PathNormalizer.classify("2024.html"));
        // A worded stem is a resource name, not an id.
        assertEquals(SegmentShape.LITERAL, PathNormalizer.classify("index.html"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/app.js", "/a/b/style.css", "/img/logo.PNG", "/bundle.js.map", "/f.woff2"})
    @DisplayName("static assets are recognised")
    void staticAssets(String path) {
        assertTrue(PathNormalizer.isStaticPath(path), path);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/api/users", "/download", "/a/b/c", "/report.php", "/v1/items/42"})
    @DisplayName("application endpoints are not static assets")
    void notStaticAssets(String path) {
        assertFalse(PathNormalizer.isStaticPath(path), path);
    }

    @Test
    @DisplayName("splitting drops empty segments from leading and repeated slashes")
    void splitting() {
        assertArrayEquals(new String[]{"api", "v2", "users"}, PathNormalizer.segments("/api/v2/users"));
        assertArrayEquals(new String[]{"api", "users"}, PathNormalizer.segments("//api///users/"));
        assertArrayEquals(new String[]{}, PathNormalizer.segments("/"));
        assertArrayEquals(new String[]{"a"}, PathNormalizer.segments("/a?q=1"));
    }
}
