package com.ffffff.spidey.skill;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FrontmatterTest {

    private static final String SKILL = """
            ---
            id: file-upload
            name: File Upload
            version: 1
            enabled: true
            owasp: [WSTG-BUSL-09, "API8:2023"]
            match:
              any:
                - request.content_type: "multipart/form-data"
                - request.body_matches: '(?i)filename="'
                - request.path_matches: '(?i)/(upload|import|avatar)(/|$)'
              none:
                - response.status: 404
            capture:
              filename: '(?i)filename="([^"]+)"'
            checklist:
              - id: ext-bypass
                title: Extension allow/deny-list bypass
                impact: 5
                effort: 1
                payloads:
                  - {name: double extension, value: "shell.php.png"}
                  - {name: null byte, value: "shell.php%00.png"}
              - id: svg-xss
                title: SVG upload leads to stored XSS
                impact: 4
                effort: 1
            llm:
              schema: findings-v1
              max_templates_per_batch: 10
            ---

            You are analysing a **file upload** endpoint.

            Quote literal evidence for every finding.
            """;

    @Test
    @DisplayName("frontmatter and body are separated at the closing fence")
    void splitsDocument() {
        Frontmatter.Document doc = Frontmatter.parse(SKILL);

        assertEquals("file-upload", doc.frontmatter().get("id"));
        assertTrue(doc.body().startsWith("You are analysing"), doc.body());
        assertTrue(doc.body().endsWith("Quote literal evidence for every finding."), doc.body());
    }

    @Test
    @DisplayName("scalars keep their types: strings, integers, booleans")
    void scalarTypes() {
        Map<String, Object> fm = Frontmatter.parse(SKILL).frontmatter();

        assertEquals("File Upload", fm.get("name"));
        assertEquals(1L, fm.get("version"));
        assertEquals(Boolean.TRUE, fm.get("enabled"));
    }

    @Test
    @DisplayName("inline flow lists parse, including quoted items containing a colon")
    void flowList() {
        Map<String, Object> fm = Frontmatter.parse(SKILL).frontmatter();

        assertEquals(List.of("WSTG-BUSL-09", "API8:2023"), fm.get("owasp"));
    }

    @Test
    @DisplayName("nested match blocks parse into lists of single-entry condition maps")
    void nestedMatchBlock() {
        Map<?, ?> match = (Map<?, ?>) Frontmatter.parse(SKILL).frontmatter().get("match");
        List<?> any = (List<?>) match.get("any");

        assertEquals(3, any.size());
        assertEquals(Map.of("request.content_type", "multipart/form-data"), any.get(0));
        assertEquals(Map.of("request.body_matches", "(?i)filename=\""), any.get(1));

        List<?> none = (List<?>) match.get("none");
        assertEquals(Map.of("response.status", 404L), none.get(0));
    }

    @Test
    @DisplayName("single quotes are literal, so a regex survives intact")
    void singleQuotesAreLiteral() {
        Map<?, ?> capture = (Map<?, ?>) Frontmatter.parse(SKILL).frontmatter().get("capture");

        assertEquals("(?i)filename=\"([^\"]+)\"", capture.get("filename"));
    }

    @Test
    @DisplayName("a list of maps started on the dash continues on the following lines")
    void listOfMultiKeyMaps() {
        List<?> checklist = (List<?>) Frontmatter.parse(SKILL).frontmatter().get("checklist");

        assertEquals(2, checklist.size());
        Map<?, ?> first = (Map<?, ?>) checklist.get(0);
        assertEquals("ext-bypass", first.get("id"));
        assertEquals("Extension allow/deny-list bypass", first.get("title"));
        assertEquals(5L, first.get("impact"));
        assertEquals(1L, first.get("effort"));

        List<?> payloads = (List<?>) first.get("payloads");
        assertEquals(2, payloads.size());
        assertEquals(Map.of("name", "double extension", "value", "shell.php.png"), payloads.get(0));

        Map<?, ?> second = (Map<?, ?>) checklist.get(1);
        assertEquals("svg-xss", second.get("id"));
        assertNull(second.get("payloads"), "an entry with no payloads simply has none");
    }

    @Test
    @DisplayName("a colon inside a regex is not mistaken for a mapping")
    void colonInsideRegex() {
        Object parsed = Frontmatter.parseYaml("pattern: '(?:alpha|beta):[0-9]+'");

        assertEquals("(?:alpha|beta):[0-9]+", ((Map<?, ?>) parsed).get("pattern"));
    }

    @Test
    @DisplayName("a URL value is not mistaken for a mapping")
    void urlValue() {
        Object parsed = Frontmatter.parseYaml("ref: https://portswigger.net/web-security");

        assertEquals("https://portswigger.net/web-security", ((Map<?, ?>) parsed).get("ref"));
    }

    @Test
    @DisplayName("comments are stripped, but a hash inside a quoted value is kept")
    void comments() {
        Object parsed = Frontmatter.parseYaml("""
                # leading comment
                id: demo    # trailing comment
                frag: '#anchor'
                """);
        Map<?, ?> map = (Map<?, ?>) parsed;

        assertEquals("demo", map.get("id"));
        assertEquals("#anchor", map.get("frag"));
    }

    @Test
    @DisplayName("a file with no frontmatter yields an empty map rather than an error")
    void noFrontmatter() {
        Frontmatter.Document doc = Frontmatter.parse("Just some notes.\n");

        assertTrue(doc.frontmatter().isEmpty());
        assertEquals("Just some notes.", doc.body().strip());
    }

    @Test
    @DisplayName("an unterminated fence is reported, not silently accepted")
    void unterminatedFence() {
        Frontmatter.ParseException e = assertThrows(Frontmatter.ParseException.class,
                () -> Frontmatter.parse("---\nid: x\nstill going\n"));

        assertTrue(e.getMessage().contains("never closed"), e.getMessage());
    }

    @Test
    @DisplayName("version-looking strings stay strings; only bare integers become numbers")
    void numberCoercionIsNarrow() {
        Map<?, ?> map = (Map<?, ?>) Frontmatter.parseYaml("""
                a: 42
                b: 1.2.3
                c: -7
                d: 1.5
                """);

        assertEquals(42L, map.get("a"));
        assertEquals("1.2.3", map.get("b"));
        assertEquals(-7L, map.get("c"));
        assertInstanceOf(String.class, map.get("d"), "floats are not needed and would surprise");
    }

    @Test
    @DisplayName("CRLF line endings parse identically")
    void crlf() {
        Frontmatter.Document doc = Frontmatter.parse("---\r\nid: x\r\n---\r\nbody\r\n");

        assertEquals("x", doc.frontmatter().get("id"));
        assertEquals("body", doc.body());
    }

    @Test
    @DisplayName("lists at their key's indentation load everywhere - the layout PyYAML writes by default")
    void sameIndentListsInsideListItems() {
        String doc = String.join("\n",
                "---",
                "id: generated",
                "owasp:",
                "- WSTG-INPV-05",
                "match:",
                "  all:",
                "  - request.has_param: id",
                "checklist:",
                "- id: first",
                "  title: First",
                "  payloads:",
                "  - name: a",
                "    value: '1'",
                "  - name: b",
                "    value: '2'",
                "  impact: 3",
                "- id: second",
                "  payloads:",
                "  - name: c",
                "    value: '3'",
                "---",
                "body");
        Map<String, Object> fm = Frontmatter.parse(doc).frontmatter();

        List<?> checklist = (List<?>) fm.get("checklist");
        assertEquals(2, checklist.size());
        Map<?, ?> first = (Map<?, ?>) checklist.get(0);
        assertEquals(2, ((List<?>) first.get("payloads")).size(), "both payloads belong to the first item");
        assertEquals(3L, first.get("impact"), "and the key after the list still belongs to it");
        assertEquals(1, ((List<?>) ((Map<?, ?>) checklist.get(1)).get("payloads")).size());
        assertEquals(List.of("WSTG-INPV-05"), fm.get("owasp"));
    }

    @Test
    @DisplayName("inside single quotes, '' is one quote - as YAML defines it")
    void singleQuoteEscape() {
        String doc = String.join("\n",
                "---",
                "id: q",
                "one: ''''",
                "two: ''''''",
                "mixed: '''a''b'''",
                "regex: '(?i)\\d+'",
                "flow: {value: 'it''s'}",
                "---",
                "body");
        Map<String, Object> fm = Frontmatter.parse(doc).frontmatter();

        assertEquals("'", fm.get("one"));
        assertEquals("''", fm.get("two"));
        assertEquals("'a'b'", fm.get("mixed"));
        assertEquals("(?i)\\d+", fm.get("regex"), "backslashes stay literal in single quotes");
        assertEquals("it's", ((Map<?, ?>) fm.get("flow")).get("value"));
    }
}
