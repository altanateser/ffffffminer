package com.ffffff.spidey.report;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class MarkdownReportTest {

    private static AnalysisResult analysis() {
        RuleEngine engine = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));
        return engine.analyze(List.of(
                Fixtures.post("/api/v2/profile/8821/avatar").authenticated()
                        .multipart("--X\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\n\nX\n--X--")
                        .build(),
                Fixtures.get("/static/app.js").responseType("application/javascript").build()));
    }

    @Test
    @DisplayName("the report leads with coverage, because that is what a retest asks for")
    void hasCoverageTable() {
        String report = MarkdownReport.render(analysis(), Instant.EPOCH, "shop.example.com");

        assertTrue(report.contains("## Coverage"));
        assertTrue(report.contains("/api/v2/profile/{id}/avatar"), report.substring(0, 600));
        assertTrue(report.indexOf("## Coverage") < report.indexOf("## Outstanding work"),
                "coverage must come before the worklist");
    }

    @Test
    @DisplayName("static assets are excluded from the coverage table")
    void excludesStaticAssets() {
        String coverage = MarkdownReport.render(analysis(), Instant.EPOCH, "x");
        int start = coverage.indexOf("## Coverage");
        int end = coverage.indexOf("## Outstanding work");

        assertFalse(coverage.substring(start, end).contains("app.js"),
                "a coverage table full of static assets is noise");
    }

    @Test
    @DisplayName("model suggestions are labelled as such wherever they appear")
    void modelFindingsAreLabelled() {
        AnalysisResult base = analysis();
        ChecklistItem suggestion = new ChecklistItem("ai1", "", base.templates().get(0).key(),
                "ssrf", "ai-x", "Tenant id is caller-controlled", "model reasoning",
                3, 0.4, 2, 3.0, ItemStatus.TODO, Origin.LLM, List.of(), List.of(), List.of(),
                "", Instant.EPOCH);
        AnalysisResult withAi = new AnalysisResult(base.templates(), base.surfaces(),
                java.util.stream.Stream.concat(base.checklist().stream(), java.util.stream.Stream.of(suggestion)).toList(),
                base.skippedSkills());

        String report = MarkdownReport.render(withAi, Instant.EPOCH, "x");

        assertTrue(report.contains("Suggested by local model"), "the summary must count them");
        assertTrue(report.contains("_(suggested by local model)_"),
                "and each one must say so where somebody might act on it");
    }

    @Test
    @DisplayName("confirmed findings get their own section carrying the tester's notes")
    void confirmedSection() {
        AnalysisResult base = analysis();
        List<ChecklistItem> items = base.checklist().stream()
                .map(i -> i.id().equals(base.checklist().get(0).id())
                        ? i.withStatus(ItemStatus.CONFIRMED).withNotes("shell.php.png stored and served")
                        : i)
                .toList();
        String report = MarkdownReport.render(
                new AnalysisResult(base.templates(), base.surfaces(), items, base.skippedSkills()),
                Instant.EPOCH, "x");

        assertTrue(report.contains("## Confirmed findings"));
        assertTrue(report.contains("shell.php.png stored and served"));
    }

    @Test
    @DisplayName("a skill that failed to load is disclosed, since its tests are missing")
    void disclosesSkippedSkills() {
        AnalysisResult base = analysis();
        String report = MarkdownReport.render(
                new AnalysisResult(base.templates(), base.surfaces(), base.checklist(),
                        java.util.Map.of("graphql", "bad regex on line 3")),
                Instant.EPOCH, "x");

        assertTrue(report.contains("Skills that failed to load"),
                "a silently absent detector is indistinguishable from a clean target");
        assertTrue(report.contains("bad regex on line 3"));
    }

    @Test
    @DisplayName("a pipe in an endpoint cannot break the table it sits in")
    void escapesTableSyntax() {
        AnalysisResult base = analysis();
        String report = MarkdownReport.render(base, Instant.EPOCH, "x");

        for (String line : report.split("\n")) {
            if (line.startsWith("| `")) {
                long pipes = line.chars().filter(c -> c == '|').count()
                        - line.split("\\\\\\|", -1).length + 1;
                assertTrue(pipes >= 6, "coverage rows must keep their column count: " + line);
            }
        }
    }
}
