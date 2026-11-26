package com.ffffff.miner.js.sourcemap;

import com.ffffff.miner.core.ScanBody;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SourceMapTest {

    private static ScanBody body(String text) {
        return ScanBody.of(text.getBytes(StandardCharsets.ISO_8859_1));
    }

    private static List<String> candidateUrls(String url, String content) {
        return SourceMapCandidates.forScript(url, body(content), null, 12)
                .stream().map(SourceMapCandidates.Candidate::url).toList();
    }

    // ---------------------------------------------------------------- candidates

    @Test
    @DisplayName("the declared sourceMappingURL comment is tried first - the js-miner gap")
    void declaredCommentWinsFirst() {
        // Upstream ignored the comment the bundler already wrote into the file and only
        // ever tried appending ".map", which misses most deployed maps.
        List<SourceMapCandidates.Candidate> candidates = SourceMapCandidates.forScript(
                "https://x.com/static/app.4f3a2b1c.js",
                body("var a=1;\n//# sourceMappingURL=app.4f3a2b1c.js.map\n"), null, 12);

        assertEquals(SourceMapCandidates.Origin.DECLARED_COMMENT, candidates.get(0).origin());
        assertEquals("https://x.com/static/app.4f3a2b1c.js.map", candidates.get(0).url());
    }

    @Test
    @DisplayName("a declared comment pointing elsewhere is followed")
    void declaredCommentCanPointAnywhere() {
        List<String> urls = candidateUrls("https://x.com/static/app.js",
                "//# sourceMappingURL=/private/maps/app.js.map");
        assertEquals("https://x.com/private/maps/app.js.map", urls.get(0));
    }

    @Test
    @DisplayName("a SourceMap response header is honoured")
    void declaredHeader() {
        List<SourceMapCandidates.Candidate> candidates = SourceMapCandidates.forScript(
                "https://x.com/app.js", body("var a=1;"), "/maps/app.js.map", 12);
        assertEquals(SourceMapCandidates.Origin.DECLARED_HEADER, candidates.get(0).origin());
        assertEquals("https://x.com/maps/app.js.map", candidates.get(0).url());
    }

    @Test
    @DisplayName("an inline data: comment is not treated as a fetchable URL")
    void inlineMapIsNotFetched() {
        List<String> urls = candidateUrls("https://x.com/app.js",
                "//# sourceMappingURL=data:application/json;base64,eyJ2ZXJzaW9uIjozfQ==");
        assertTrue(urls.stream().noneMatch(u -> u.contains("data:")), urls.toString());
    }

    @Test
    @DisplayName("content hashes are stripped, which is where modern bundles hide their maps")
    void dehashing() {
        assertEquals("app.js", SourceMapCandidates.removeContentHash("app.4f3a2b1c.js"));
        assertEquals("app.js", SourceMapCandidates.removeContentHash("app-4f3a2b1cdd.js"));
        assertEquals("main.js", SourceMapCandidates.removeContentHash("main.a1b2c3d4.chunk.js"));

        // A version number is not a content hash.
        assertEquals("jquery.3.6.0.js", SourceMapCandidates.removeContentHash("jquery.3.6.0.js"));
        assertEquals("app.js", SourceMapCandidates.removeContentHash("app.js"));
    }

    @Test
    @DisplayName("the conventional and de-hashed names are both tried")
    void conventionalNames() {
        List<String> urls = candidateUrls("https://x.com/s/app.4f3a2b1c.js", "var a=1;");
        assertTrue(urls.contains("https://x.com/s/app.4f3a2b1c.js.map"), urls.toString());
        assertTrue(urls.contains("https://x.com/s/app.js.map"), urls.toString());
    }

    @Test
    @DisplayName("minified names and sibling map directories are tried")
    void minifiedAndMapDirectories() {
        List<String> urls = candidateUrls("https://x.com/js/lib.min.js", "var a=1;");
        assertTrue(urls.contains("https://x.com/js/lib.js.map"), urls.toString());
        assertTrue(urls.stream().anyMatch(u -> u.contains("/maps/")), urls.toString());
    }

    @Test
    @DisplayName("a query string does not corrupt the candidate names")
    void queryStringHandled() {
        List<String> urls = candidateUrls("https://x.com/app.js?v=3", "var a=1;");
        assertTrue(urls.contains("https://x.com/app.js.map"), urls.toString());
        assertTrue(urls.stream().noneMatch(u -> u.contains("?v=3.map")), urls.toString());
    }

    @Test
    @DisplayName("candidates are unique and capped")
    void candidatesAreCappedAndUnique() {
        List<String> urls = candidateUrls("https://x.com/a.min.js", "var a=1;");
        assertEquals(urls.size(), java.util.Set.copyOf(urls).size(), urls.toString());
        assertTrue(SourceMapCandidates.forScript(
                "https://x.com/a.min.js", body("x"), null, 3).size() <= 3);
    }

    @Test
    @DisplayName("the comment is found from the end, where bundlers put it")
    void commentSearchedFromEnd() {
        // A bundle can embed another bundle's comment; the real one is last.
        String content = "//# sourceMappingURL=inner.js.map\n" + "x".repeat(50_000)
                + "\n//# sourceMappingURL=real.js.map";
        assertEquals("real.js.map", SourceMapCandidates.declaredCommentIn(body(content)));
    }

    @Test
    @DisplayName("a block-comment form is parsed")
    void blockCommentForm() {
        assertEquals("app.js.map",
                SourceMapCandidates.declaredCommentIn(body("/*# sourceMappingURL=app.js.map */")));
    }

    // ---------------------------------------------------------------- parsing

    @Test
    @DisplayName("a plain source map parses with its content")
    void plainMap() {
        SourceMapDocument document = SourceMapDocument.parse("""
                {"version":3,"file":"app.js",
                 "sources":["src/a.js","src/b.js"],
                 "sourcesContent":["const a=1;","const b=2;"],
                 "mappings":"AAAA"}
                """).orElseThrow();

        assertEquals(List.of("src/a.js", "src/b.js"), document.sources());
        assertEquals("const a=1;", document.contents().get(0));
        assertEquals(2, document.recoverableCount());
        assertEquals(3, document.version());
    }

    @Test
    @DisplayName("sourceRoot is applied, so files land at the right depth")
    void sourceRootApplied() {
        // Upstream ignored sourceRoot entirely.
        SourceMapDocument document = SourceMapDocument.parse("""
                {"version":3,"sourceRoot":"webpack:///src",
                 "sources":["a.js","b.js"],"sourcesContent":["x","y"],"mappings":""}
                """).orElseThrow();
        assertEquals(List.of("webpack:///src/a.js", "webpack:///src/b.js"), document.sources());
    }

    @Test
    @DisplayName("index maps are flattened through their sections")
    void indexMaps() {
        // An index map has no sources of its own; upstream's flat parser saw nothing.
        SourceMapDocument document = SourceMapDocument.parse("""
                {"version":3,"sections":[
                  {"offset":{"line":0,"column":0},
                   "map":{"version":3,"sources":["one.js"],"sourcesContent":["1"],"mappings":""}},
                  {"offset":{"line":10,"column":0},
                   "map":{"version":3,"sources":["two.js"],"sourcesContent":["2"],"mappings":""}}]}
                """).orElseThrow();

        assertEquals(List.of("one.js", "two.js"), document.sources());
        assertEquals(2, document.sectionCount());
        assertEquals(2, document.recoverableCount());
    }

    @Test
    @DisplayName("a map without sourcesContent is still useful, and still accepted")
    void mapWithoutContent() {
        // js-miner required the literal "sourcesContent" substring. Maps built without it
        // cannot be turned back into source, but their sources array still discloses the
        // whole internal tree.
        SourceMapDocument document = SourceMapDocument.parse(
                "{\"version\":3,\"sources\":[\"src/secret/internal.ts\"],\"mappings\":\"\"}")
                .orElseThrow();

        assertEquals(1, document.sources().size());
        assertEquals(0, document.recoverableCount());
        assertFalse(document.isEmpty());
    }

    @Test
    @DisplayName("mismatched sources and sourcesContent lengths do not throw")
    void mismatchedLengths() {
        SourceMapDocument document = SourceMapDocument.parse(
                "{\"version\":3,\"sources\":[\"a\",\"b\",\"c\"],\"sourcesContent\":[\"x\"],\"mappings\":\"\"}")
                .orElseThrow();
        assertEquals(3, document.sources().size());
        assertEquals(1, document.recoverableCount());
    }

    @Test
    @DisplayName("a null entry in sourcesContent is tolerated")
    void nullContentEntry() {
        SourceMapDocument document = SourceMapDocument.parse(
                "{\"version\":3,\"sources\":[\"a\",\"b\"],\"sourcesContent\":[null,\"y\"],\"mappings\":\"\"}")
                .orElseThrow();
        assertEquals(1, document.recoverableCount());
    }

    @Test
    @DisplayName("malformed or irrelevant JSON is rejected without throwing")
    void malformedInput() {
        assertTrue(SourceMapDocument.parse("{not json").isEmpty());
        assertTrue(SourceMapDocument.parse("{}").isEmpty());
        assertTrue(SourceMapDocument.parse("{\"version\":3,\"sources\":[]}").isEmpty());
        assertTrue(SourceMapDocument.parse("[1,2,3]").isEmpty());
    }

    @Test
    @DisplayName("the cheap pre-check agrees with the parser")
    void looksLikeCheck() {
        assertTrue(SourceMapDocument.looksLikeSourceMap(
                "{\"version\":3,\"sources\":[\"a\"],\"mappings\":\"AAAA\"}"));
        assertTrue(SourceMapDocument.looksLikeSourceMap(
                "{\"version\":3,\"sections\":[],\"sources\":[]}"));
        assertFalse(SourceMapDocument.looksLikeSourceMap("{\"data\":[1,2,3]}"));
    }

}
