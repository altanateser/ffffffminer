package com.ffffff.spidey.report;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.rules.AnalysisResult;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Renders the checklist as Markdown.
 *
 * <p>Markdown because the audience is the tester and their team: it pastes into a ticket, a
 * wiki, a report template or a git repo without conversion, and it stays readable when it gets
 * there. A polished HTML deliverable is a different document with a different audience, and
 * pretending one artefact serves both produces something that serves neither.
 *
 * <p>Two sections, in the order they are useful. <b>Coverage</b> first, because the question a
 * retest or a peer review actually asks is "what was tested and what was not". <b>Outstanding
 * work</b> second, ranked, because that is what the tester does next.
 */
public final class MarkdownReport {

    private MarkdownReport() {
    }

    public static String render(AnalysisResult result, Instant generatedAt, String target) {
        Map<String, EndpointTemplate> byKey = result.templatesByKey();
        List<ChecklistItem> checklist = result.checklist();

        StringBuilder out = new StringBuilder(8192);
        out.append("# spidEy — attack surface and checklist\n\n");
        if (target != null && !target.isBlank()) {
            out.append("**Target:** ").append(target).append("  \n");
        }
        out.append("**Generated:** ").append(generatedAt).append("\n\n");

        appendSummary(out, result, checklist);
        appendCoverage(out, result, checklist, byKey);
        appendOutstanding(out, checklist, byKey);
        appendConfirmed(out, checklist, byKey);
        appendMethod(out, result);
        return out.toString();
    }

    private static void appendSummary(StringBuilder out, AnalysisResult result,
                                      List<ChecklistItem> checklist) {
        long done = checklist.stream().filter(i -> i.status().isClosed()).count();
        long confirmed = checklist.stream().filter(i -> i.status() == ItemStatus.CONFIRMED).count();
        long fromModel = checklist.stream().filter(i -> i.origin() == Origin.LLM).count();

        out.append("## Summary\n\n");
        out.append("| | |\n|---|---|\n");
        out.append("| Endpoints | ").append(result.templates().size()).append(" |\n");
        out.append("| Surfaces recognised | ").append(result.surfaces().size()).append(" |\n");
        out.append("| Checklist items | ").append(checklist.size()).append(" |\n");
        out.append("| Worked | ").append(done).append(" |\n");
        out.append("| Confirmed findings | ").append(confirmed).append(" |\n");
        if (fromModel > 0) {
            out.append("| Suggested by local model | ").append(fromModel).append(" |\n");
        }
        out.append('\n');
    }

    /**
     * What was tested, per endpoint.
     *
     * <p>This table is the part worth keeping. A list of findings says what was found; only a
     * coverage table can show that an endpoint was looked at and cleared, which is what a
     * retest needs and what a reviewer asks for.
     */
    private static void appendCoverage(StringBuilder out, AnalysisResult result,
                                       List<ChecklistItem> checklist,
                                       Map<String, EndpointTemplate> byKey) {
        Map<String, List<ChecklistItem>> byEndpoint = new LinkedHashMap<>();
        for (ChecklistItem item : checklist) {
            byEndpoint.computeIfAbsent(item.endpointKey(), k -> new ArrayList<>()).add(item);
        }

        out.append("## Coverage\n\n");
        out.append("| Endpoint | Hits | Auth | Items | Worked | Confirmed |\n");
        out.append("|---|---:|:---:|---:|---:|---:|\n");

        for (EndpointTemplate template : result.templates()) {
            if (template.isStatic()) {
                continue;
            }
            List<ChecklistItem> items = byEndpoint.getOrDefault(template.key(), List.of());
            long worked = items.stream().filter(i -> i.status().isClosed()).count();
            long confirmed = items.stream().filter(i -> i.status() == ItemStatus.CONFIRMED).count();
            out.append("| `").append(escape(template.label())).append("` | ")
                    .append(template.hitCount()).append(" | ")
                    .append(template.authenticated() ? "yes" : "—").append(" | ")
                    .append(items.size()).append(" | ")
                    .append(worked).append(" | ")
                    .append(confirmed == 0 ? "—" : String.valueOf(confirmed)).append(" |\n");
        }
        out.append('\n');
    }

    private static void appendOutstanding(StringBuilder out, List<ChecklistItem> checklist,
                                          Map<String, EndpointTemplate> byKey) {
        List<ChecklistItem> open = checklist.stream()
                .filter(i -> !i.status().isClosed())
                .toList();

        out.append("## Outstanding work\n\n");
        if (open.isEmpty()) {
            out.append("Every item has been worked.\n\n");
            return;
        }
        out.append(open.size()).append(" open item(s), highest value first.\n\n");

        for (ChecklistItem item : open) {
            EndpointTemplate endpoint = byKey.get(item.endpointKey());
            out.append("### ").append(escape(item.title()));
            if (item.origin() == Origin.LLM) {
                // Never let a model's suggestion read as a deterministic detection in a
                // document somebody else will act on.
                out.append(" _(suggested by local model)_");
            }
            out.append('\n');
            out.append("`").append(endpoint == null ? "?" : escape(endpoint.label())).append("`")
                    .append("  — score ").append(item.score())
                    .append(", impact ").append(item.impact())
                    .append(", effort ").append(item.effort()).append('\n');
            if (!item.owaspTags().isEmpty()) {
                out.append("OWASP: ").append(String.join(", ", item.owaspTags())).append('\n');
            }
            if (!item.rationale().isBlank()) {
                out.append('\n').append(item.rationale().strip()).append('\n');
            }
            appendPayloads(out, item);
            if (!item.notes().isBlank()) {
                out.append("\n> ").append(item.notes().replace("\n", "\n> ")).append('\n');
            }
            out.append('\n');
        }
    }

    private static void appendConfirmed(StringBuilder out, List<ChecklistItem> checklist,
                                        Map<String, EndpointTemplate> byKey) {
        List<ChecklistItem> confirmed = checklist.stream()
                .filter(i -> i.status() == ItemStatus.CONFIRMED)
                .toList();
        if (confirmed.isEmpty()) {
            return;
        }
        out.append("## Confirmed findings\n\n");
        for (ChecklistItem item : confirmed) {
            EndpointTemplate endpoint = byKey.get(item.endpointKey());
            out.append("### ").append(escape(item.title())).append('\n');
            out.append("`").append(endpoint == null ? "?" : escape(endpoint.label())).append("`\n\n");
            if (!item.notes().isBlank()) {
                out.append(item.notes().strip()).append('\n');
            } else {
                out.append("_No notes recorded._\n");
            }
            out.append('\n');
        }
    }

    private static void appendPayloads(StringBuilder out, ChecklistItem item) {
        if (item.payloads().isEmpty()) {
            return;
        }
        out.append("\n```\n");
        for (Payload payload : item.payloads()) {
            out.append(payload.value()).append('\n');
        }
        out.append("```\n");
    }

    private static void appendMethod(StringBuilder out, AnalysisResult result) {
        out.append("## How this was produced\n\n");
        out.append("Proxy history and sitemap were collapsed into endpoint templates, then ")
                .append("matched against spidEy's skill pack. Items marked _suggested by local ")
                .append("model_ came from a locally-hosted model and were kept only where the ")
                .append("model quoted evidence found verbatim in the observed traffic.\n\n");
        if (!result.skippedSkills().isEmpty()) {
            out.append("**Skills that failed to load** (their tests are absent from this report):\n\n");
            result.skippedSkills().forEach((id, reason) ->
                    out.append("- `").append(id).append("` — ").append(reason).append('\n'));
            out.append('\n');
        }
    }

    /** Escapes the pipe, which would otherwise break a table cell. */
    private static String escape(String text) {
        return text.replace("|", "\\|");
    }
}
