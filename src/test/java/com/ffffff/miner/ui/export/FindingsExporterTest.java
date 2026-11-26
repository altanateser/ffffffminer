package com.ffffff.miner.ui.export;

import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.Json;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FindingsExporterTest {

    private static final String XSS = "\"><script>alert(1)</script>";
    private static final String CSV_INJECTION = "=cmd|'/c calc'!A1";

    private static Finding finding(String... evidence) {
        FindingDraft.Builder b = FindingDraft.of(FindingType.SECRETS,
                EvidenceRef.none("https://example.com/app.js", "example.com", 443, true));
        for (String e : evidence) {
            b.evidence(Evidence.of(e));
        }
        return Finding.from(b.build(), Instant.parse("2026-07-29T12:00:00Z"));
    }

    @Test
    @DisplayName("HTML export escapes script payloads lifted out of scanned files")
    void htmlEscapesXss() {
        String html = FindingsExporter.toHtml(List.of(finding(XSS)));

        // Evidence is attacker-controlled text from third-party JavaScript. An unescaped
        // report is a stored XSS in the analyst's own browser.
        assertFalse(html.contains("<script>alert(1)</script>"),
                "raw script tag leaked into the report");
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"), "should be escaped");
        assertTrue(html.contains("Content-Security-Policy"), "report should carry a CSP");
        assertTrue(html.contains("default-src 'none'"), "CSP should block all fetching");
    }

    @Test
    @DisplayName("HTML export escapes ampersands and quotes without double-escaping")
    void htmlEscapesEntities() {
        String html = FindingsExporter.toHtml(List.of(finding("a&b\"c'd")));
        assertTrue(html.contains("a&amp;b&quot;c&#39;d"), html.substring(0, Math.min(400, html.length())));
        assertFalse(html.contains("&amp;amp;"), "must not double-escape");
    }

    @Test
    @DisplayName("CSV export neutralises spreadsheet formula injection")
    void csvNeutralisesFormulas() {
        // Opening an export in Excel must not execute a string a scanned site controlled.
        assertEquals("'" + CSV_INJECTION, FindingsExporter.csvField(CSV_INJECTION));
        assertEquals("'+1", FindingsExporter.csvField("+1"));
        assertEquals("'-1", FindingsExporter.csvField("-1"));
        assertEquals("'@import", FindingsExporter.csvField("@import"));
        assertEquals("safe", FindingsExporter.csvField("safe"), "ordinary values are untouched");
        assertEquals("", FindingsExporter.csvField(null));

        String csv = FindingsExporter.toCsv(List.of(finding(CSV_INJECTION)));
        assertTrue(csv.contains("\"'" + CSV_INJECTION + "\""), csv);
    }

    @Test
    @DisplayName("CSV export follows RFC 4180 quoting")
    void csvQuoting() {
        String csv = FindingsExporter.toCsv(List.of(finding("has \"quotes\" and, commas")));
        assertTrue(csv.contains("\"\"quotes\"\""), "embedded quotes must be doubled");
        assertTrue(csv.contains("\r\n"), "records must be CRLF-terminated");

        // Every row must have the same field count as the header.
        String[] lines = csv.split("\r\n");
        assertEquals(2, lines.length);
        assertEquals(countFields(lines[0]), countFields(lines[1]));
    }

    @Test
    @DisplayName("JSON export is valid and round-trips")
    void jsonRoundTrips() {
        String json = FindingsExporter.toJson(List.of(finding(XSS, "second")));
        Map<String, Object> parsed = Json.readObject(json);

        assertEquals("ffffffminer", parsed.get("tool"));
        assertEquals(1L, parsed.get("count"));

        List<?> findings = (List<?>) parsed.get("findings");
        Map<?, ?> first = (Map<?, ?>) findings.get(0);
        assertEquals("js.secrets", first.get("type"));
        assertEquals("https://example.com/app.js", first.get("url"));

        List<?> evidence = (List<?>) first.get("evidence");
        assertEquals(2, evidence.size());
        // The payload must survive verbatim - JSON needs escaping, not sanitising.
        assertEquals(XSS, ((Map<?, ?>) evidence.get(0)).get("value"));
    }

    @Test
    @DisplayName("an empty finding set still produces valid output in every format")
    void emptyExports() {
        assertEquals(0L, Json.readObject(FindingsExporter.toJson(List.of())).get("count"));

        String csv = FindingsExporter.toCsv(List.of());
        assertTrue(csv.startsWith("\"id\""), "header row should still be written");

        String html = FindingsExporter.toHtml(List.of());
        assertTrue(html.contains("0 findings"), html.substring(0, Math.min(600, html.length())));
    }

    private static int countFields(String csvLine) {
        int count = 0;
        boolean inQuotes = false;
        for (int i = 0; i < csvLine.length(); i++) {
            char c = csvLine.charAt(i);
            if (c == '"') {
                inQuotes = !inQuotes;
            } else if (c == ',' && !inQuotes) {
                count++;
            }
        }
        return count + 1;
    }
}
