package com.ffffff.miner.ui.export;

import com.ffffff.miner.Branding;
import com.ffffff.miner.core.AtomicFiles;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.Json;
import com.ffffff.miner.core.Severity;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Writes findings out as JSON, CSV, or a self-contained HTML report.
 *
 * <p>Burp Community has no report generation at all, so this is the only way work leaves
 * the tool.
 *
 * <p>Both text formats treat finding content as hostile, because it is: evidence values
 * are strings lifted verbatim out of third-party JavaScript. HTML output is fully
 * escaped and carries a restrictive CSP; CSV output is guarded against spreadsheet
 * formula injection.
 */
public final class FindingsExporter {

    /** Formats the exporter can produce. */
    public enum Format {
        JSON("json"), CSV("csv"), HTML("html"), SARIF("sarif");

        private final String extension;

        Format(String extension) {
            this.extension = extension;
        }

        public String extension() {
            return extension;
        }
    }

    private FindingsExporter() {
    }

    public static void export(Format format, Path target, List<Finding> findings) throws IOException {
        String content = switch (format) {
            case JSON -> toJson(findings);
            case CSV -> toCsv(findings);
            case HTML -> toHtml(findings);
            case SARIF -> toSarif(findings);
        };
        AtomicFiles.writeString(target, content);
    }

    // ------------------------------------------------------------------ JSON

    static String toJson(List<Finding> findings) {
        List<Object> items = new ArrayList<>(findings.size());
        for (Finding f : findings) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", f.id());
            m.put("type", f.type().id());
            m.put("title", f.title());
            m.put("severity", f.severity().name());
            m.put("confidence", f.confidence().name());
            m.put("host", f.host());
            m.put("port", (long) f.port());
            m.put("secure", f.secure());
            m.put("url", f.url());
            m.put("detail", f.detail());
            m.put("firstSeen", f.firstSeen().toString());
            m.put("lastSeen", f.lastSeen().toString());
            m.put("occurrences", (long) f.occurrences());
            m.put("falsePositive", f.isFalsePositive());
            m.put("note", f.note());
            m.put("tags", new ArrayList<>(f.tags()));
            m.put("attributes", new LinkedHashMap<>(f.attributes()));

            List<Object> evidence = new ArrayList<>();
            for (Evidence e : f.evidence()) {
                Map<String, Object> em = new LinkedHashMap<>();
                em.put("value", e.value());
                em.put("detail", e.detail());
                evidence.add(em);
            }
            m.put("evidence", evidence);
            items.add(m);
        }

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("tool", Branding.NAME);
        document.put("toolVersion", Branding.version());
        document.put("exportedAt", Instant.now().toString());
        document.put("count", (long) findings.size());
        document.put("findings", items);
        return Json.write(document);
    }

    // ----------------------------------------------------------------- SARIF

    /**
     * SARIF 2.1.0, the format CI systems and GitHub code scanning consume.
     *
     * <p>Burp Community cannot generate reports at all, so without this there is no way
     * to get findings into a pipeline. One rule per finding type, one result per finding,
     * with the URL as the artifact location.
     */
    public static String toSarif(List<Finding> findings) {
        // One rule per type actually present, so the rules array is not padded with
        // types this run never produced.
        Map<String, Finding> typeExamples = new LinkedHashMap<>();
        for (Finding f : findings) {
            typeExamples.putIfAbsent(f.type().id(), f);
        }

        List<Object> rules = new ArrayList<>();
        for (Map.Entry<String, Finding> entry : typeExamples.entrySet()) {
            Map<String, Object> rule = new LinkedHashMap<>();
            rule.put("id", entry.getKey());
            rule.put("name", entry.getValue().type().name());
            rule.put("shortDescription", Map.of("text", entry.getValue().type().title()));
            rule.put("defaultConfiguration",
                    Map.of("level", sarifLevel(entry.getValue().type().defaultSeverity())));
            rule.put("properties", Map.of("tags", List.of(
                    entry.getValue().type().group().name().toLowerCase(java.util.Locale.ROOT))));
            rules.add(rule);
        }

        List<Object> results = new ArrayList<>();
        for (Finding f : findings) {
            if (f.isFalsePositive()) {
                continue;
            }
            Map<String, Object> location = new LinkedHashMap<>();
            location.put("physicalLocation", Map.of(
                    "artifactLocation", Map.of("uri", f.url())));

            Map<String, Object> result = new LinkedHashMap<>();
            result.put("ruleId", f.type().id());
            result.put("level", sarifLevel(f.severity()));
            result.put("message", Map.of("text", messageFor(f)));
            result.put("locations", List.of(location));
            result.put("partialFingerprints", Map.of("ffffffminerId", f.id()));
            result.put("properties", Map.of(
                    "confidence", f.confidence().name(),
                    "occurrences", (long) f.occurrences(),
                    "firstSeen", f.firstSeen().toString()));
            results.add(result);
        }

        Map<String, Object> driver = new LinkedHashMap<>();
        driver.put("name", Branding.NAME);
        driver.put("version", Branding.version());
        driver.put("informationUri", "https://github.com/PortSwigger/param-miner");
        driver.put("rules", rules);

        Map<String, Object> run = new LinkedHashMap<>();
        run.put("tool", Map.of("driver", driver));
        run.put("results", results);

        Map<String, Object> document = new LinkedHashMap<>();
        document.put("$schema",
                "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json");
        document.put("version", "2.1.0");
        document.put("runs", List.of(run));
        return Json.write(document);
    }

    private static String messageFor(Finding f) {
        StringBuilder text = new StringBuilder(f.title());
        List<Evidence> evidence = f.evidence();
        if (!evidence.isEmpty()) {
            text.append(" - ").append(evidence.get(0).summary(160));
            if (evidence.size() > 1) {
                text.append(" (+").append(evidence.size() - 1).append(" more)");
            }
        }
        return text.toString();
    }

    /** SARIF has four levels; map ours onto them. */
    private static String sarifLevel(Severity severity) {
        return switch (severity) {
            case HIGH -> "error";
            case MEDIUM -> "warning";
            case LOW -> "note";
            case INFORMATION -> "note";
        };
    }

    // ------------------------------------------------------------------- CSV

    private static final String[] CSV_HEADERS = {
            "id", "type", "title", "severity", "confidence", "host", "port", "url",
            "firstSeen", "lastSeen", "occurrences", "falsePositive", "evidenceCount",
            "evidence", "note", "tags"};

    static String toCsv(List<Finding> findings) {
        StringBuilder sb = new StringBuilder(1024);
        writeCsvRow(sb, List.of(CSV_HEADERS));
        for (Finding f : findings) {
            List<String> row = new ArrayList<>(CSV_HEADERS.length);
            row.add(f.id());
            row.add(f.type().id());
            row.add(f.title());
            row.add(f.severity().displayName());
            row.add(f.confidence().displayName());
            row.add(f.host());
            row.add(Integer.toString(f.port()));
            row.add(f.url());
            row.add(f.firstSeen().toString());
            row.add(f.lastSeen().toString());
            row.add(Integer.toString(f.occurrences()));
            row.add(Boolean.toString(f.isFalsePositive()));
            row.add(Integer.toString(f.evidence().size()));
            row.add(truncate(String.join("; ", f.evidence().stream().map(Evidence::value).toList()), 4000));
            row.add(f.note());
            row.add(String.join("; ", f.tags()));
            writeCsvRow(sb, row);
        }
        return sb.toString();
    }

    private static void writeCsvRow(StringBuilder sb, List<String> fields) {
        for (int i = 0; i < fields.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append('"').append(csvField(fields.get(i)).replace("\"", "\"\"")).append('"');
        }
        sb.append("\r\n"); // RFC 4180
    }

    /**
     * Neutralises spreadsheet formula injection.
     *
     * <p>A finding's evidence is attacker-controlled text. Excel and Sheets evaluate any
     * cell starting with {@code = + - @}, so exporting a discovered string like
     * {@code =cmd|'/c calc'!A1} and opening the result would execute it on the analyst's
     * own machine. A leading apostrophe forces the cell to be treated as text.
     */
    static String csvField(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        char first = value.charAt(0);
        boolean dangerous = first == '=' || first == '+' || first == '-' || first == '@'
                || first == '\t' || first == '\r';
        return dangerous ? "'" + value : value;
    }

    // ------------------------------------------------------------------ HTML

    static String toHtml(List<Finding> findings) {
        Map<Severity, Integer> bySeverity = new LinkedHashMap<>();
        for (Severity s : Severity.values()) {
            bySeverity.put(s, 0);
        }
        for (Finding f : findings) {
            bySeverity.merge(f.severity(), 1, Integer::sum);
        }

        StringBuilder sb = new StringBuilder(8192);
        sb.append("<!doctype html>\n<html lang=\"en\">\n<head>\n")
                .append("<meta charset=\"utf-8\">\n")
                // Self-contained and inert: no network access even if escaping slipped.
                .append("<meta http-equiv=\"Content-Security-Policy\" ")
                .append("content=\"default-src 'none'; style-src 'unsafe-inline'\">\n")
                .append("<title>").append(esc(Branding.NAME)).append(" report</title>\n")
                .append("<style>\n").append(css()).append("</style>\n</head>\n<body>\n");

        sb.append("<h1>").append(esc(Branding.NAME)).append(" report</h1>\n")
                .append("<p class=\"meta\">Generated ").append(esc(Instant.now().toString()))
                .append(" &middot; ").append(findings.size()).append(" findings</p>\n");

        sb.append("<div class=\"summary\">");
        for (Map.Entry<Severity, Integer> e : bySeverity.entrySet()) {
            sb.append("<span class=\"chip sev-").append(e.getKey().name().toLowerCase(java.util.Locale.ROOT))
                    .append("\">").append(esc(e.getKey().displayName())).append(": ")
                    .append(e.getValue()).append("</span>");
        }
        sb.append("</div>\n");

        for (Finding f : findings) {
            sb.append("<section class=\"finding\">\n")
                    .append("<h2><span class=\"chip sev-")
                    .append(f.severity().name().toLowerCase(java.util.Locale.ROOT)).append("\">")
                    .append(esc(f.severity().displayName())).append("</span> ")
                    .append(esc(f.title())).append("</h2>\n")
                    .append("<table class=\"kv\">")
                    .append(kv("URL", f.url()))
                    .append(kv("Host", f.authority()))
                    .append(kv("Confidence", f.confidence().displayName()))
                    .append(kv("First seen", f.firstSeen().toString()))
                    .append(kv("Last seen", f.lastSeen().toString()))
                    .append(kv("Occurrences", Integer.toString(f.occurrences())));
            for (Map.Entry<String, String> a : f.attributes().entrySet()) {
                sb.append(kv(a.getKey(), a.getValue()));
            }
            sb.append("</table>\n");

            if (!f.detail().isBlank()) {
                sb.append("<p>").append(esc(f.detail())).append("</p>\n");
            }

            List<Evidence> evidence = f.evidence();
            if (!evidence.isEmpty()) {
                sb.append("<h3>Evidence (").append(evidence.size()).append(")</h3>\n<ul>\n");
                for (Evidence e : evidence) {
                    sb.append("<li><pre>").append(esc(e.value())).append("</pre>");
                    if (!e.detail().isBlank()) {
                        sb.append("<span class=\"meta\">").append(esc(e.detail())).append("</span>");
                    }
                    sb.append("</li>\n");
                }
                sb.append("</ul>\n");
            }
            sb.append("</section>\n");
        }

        sb.append("</body>\n</html>\n");
        return sb.toString();
    }

    private static String kv(String key, String value) {
        return "<tr><th>" + esc(key) + "</th><td>" + esc(value) + "</td></tr>";
    }

    private static String css() {
        return """
                :root { color-scheme: light dark; }
                body { font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
                       margin: 2rem auto; max-width: 60rem; padding: 0 1rem; }
                h1 { margin-bottom: .25rem; }
                .meta { opacity: .7; font-size: .875rem; }
                .summary { margin: 1rem 0 2rem; display: flex; flex-wrap: wrap; gap: .5rem; }
                .chip { display: inline-block; padding: .15rem .5rem; border-radius: .35rem;
                        font-size: .8rem; font-weight: 600; border: 1px solid currentColor; }
                .sev-high { color: #c0392b; }
                .sev-medium { color: #d35400; }
                .sev-low { color: #b7950b; }
                .sev-information { color: #2874a6; }
                .finding { border-top: 1px solid rgba(128,128,128,.35); padding: 1rem 0; }
                .finding h2 { font-size: 1.05rem; display: flex; align-items: center; gap: .5rem; }
                table.kv { border-collapse: collapse; margin: .5rem 0; }
                table.kv th { text-align: left; padding: .15rem 1rem .15rem 0;
                              font-weight: 600; opacity: .75; vertical-align: top; white-space: nowrap; }
                table.kv td { padding: .15rem 0; word-break: break-all; }
                pre { margin: 0; white-space: pre-wrap; word-break: break-all;
                      background: rgba(128,128,128,.12); padding: .3rem .45rem; border-radius: .25rem; }
                ul { padding-left: 1.25rem; }
                li { margin: .35rem 0; }
                """;
    }

    /**
     * HTML-escapes text.
     *
     * <p>Not optional. Evidence values come straight out of third-party JavaScript, so
     * an unescaped report is a stored XSS in the analyst's own browser - trivially
     * reachable by anyone who can get a string into a scanned file.
     */
    static String esc(String s) {
        if (s == null) {
            return "";
        }
        StringBuilder out = new StringBuilder(s.length() + 16);
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&' -> out.append("&amp;");
                case '<' -> out.append("&lt;");
                case '>' -> out.append("&gt;");
                case '"' -> out.append("&quot;");
                case '\'' -> out.append("&#39;");
                default -> out.append(c);
            }
        }
        return out.toString();
    }

    private static String truncate(String s, int max) {
        return (s.length() <= max) ? s : s.substring(0, max - 1) + "…";
    }
}
