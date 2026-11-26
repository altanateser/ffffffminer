package com.ffffff.spidey.persist;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.skill.SkillLoader;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SidecarStoreTest {

    private static AnalysisResult analyse(String path) {
        RuleEngine engine = RuleEngine.compile(SkillLoader.loadBuiltIns().skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));
        return engine.analyze(List.of(
                Fixtures.post(path).authenticated()
                        .multipart("--X\nContent-Disposition: form-data; name=\"f\"; filename=\"a.png\"\n\nX\n--X--")
                        .build()));
    }

    @Test
    @DisplayName("status and notes survive a save and reload")
    void roundTrip(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("spidey-checklist.json");
        AnalysisResult first = analyse("/api/v2/profile/8821/avatar");

        ChecklistItem marked = first.checklist().get(0)
                .withStatus(ItemStatus.CONFIRMED)
                .withNotes("Confirmed: shell.php.png stored and served from /uploads/.");
        List<ChecklistItem> saved = first.checklist().stream()
                .map(i -> i.id().equals(marked.id()) ? marked : i).toList();

        SidecarStore.save(file, first.templates(), saved, Instant.parse("2026-08-25T12:00:00Z"));
        assertTrue(Files.size(file) > 0);

        Map<String, SidecarStore.UserState> state = SidecarStore.loadUserState(file);
        assertEquals(ItemStatus.CONFIRMED, state.get(marked.id()).status());
        assertTrue(state.get(marked.id()).notes().contains("shell.php.png"));
    }

    @Test
    @DisplayName("a retest merges onto the same rows even though the id in the URL changed")
    void retestMerges(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("spidey-checklist.json");

        AnalysisResult before = analyse("/api/v2/profile/8821/avatar");
        ChecklistItem marked = before.checklist().get(0).withStatus(ItemStatus.NOT_APPLICABLE);
        List<ChecklistItem> saved = before.checklist().stream()
                .map(i -> i.id().equals(marked.id()) ? marked : i).toList();
        SidecarStore.save(file, before.templates(), saved, Instant.EPOCH);

        // Three weeks later the same endpoint is browsed with a different object id.
        AnalysisResult after = analyse("/api/v2/profile/40317/avatar");
        List<ChecklistItem> merged = SidecarStore.merge(after.checklist(),
                SidecarStore.loadUserState(file));

        ChecklistItem restored = merged.stream()
                .filter(i -> i.id().equals(marked.id())).findFirst().orElseThrow();
        assertEquals(ItemStatus.NOT_APPLICABLE, restored.status(),
                "the tester's verdict must come back on a retest");
        assertEquals(merged.size(), after.checklist().size(), "merging must not duplicate rows");
    }

    @Test
    @DisplayName("the merge takes user state and never stale scores or titles")
    void mergeKeepsFreshDerivedData(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        AnalysisResult result = analyse("/api/v2/profile/1/avatar");
        ChecklistItem item = result.checklist().get(0);

        // A saved row carrying a deliberately wrong title and score, as an edited file might.
        ChecklistItem stale = new ChecklistItem(item.id(), item.surfaceId(), item.endpointKey(),
                item.skillId(), item.testId(), "STALE TITLE", "", 1, 0.1, 3, 0.1,
                ItemStatus.DONE, item.origin(), List.of(), List.of(), List.of(),
                "my note", Instant.EPOCH);
        SidecarStore.save(file, result.templates(), List.of(stale), Instant.EPOCH);

        List<ChecklistItem> merged = SidecarStore.merge(result.checklist(),
                SidecarStore.loadUserState(file));
        ChecklistItem got = merged.stream().filter(i -> i.id().equals(item.id())).findFirst().orElseThrow();

        assertEquals(ItemStatus.DONE, got.status(), "user state wins");
        assertEquals("my note", got.notes(), "user state wins");
        assertNotEquals("STALE TITLE", got.title(), "derived data must come from the fresh analysis");
        assertEquals(item.score(), got.score(), "derived data must come from the fresh analysis");
        assertFalse(got.payloads().isEmpty(), "payloads come from the current skill, not the file");
    }

    private static ChecklistItem aiFinding(AnalysisResult base) {
        return new ChecklistItem("ai-1", "", base.templates().get(0).key(), "file-upload",
                "ai-abc", "Upload path is attacker-chosen", "model reasoning", 3, 0.4, 2, 0.0,
                ItemStatus.TODO, com.ffffff.spidey.model.Origin.LLM,
                List.of(new com.ffffff.spidey.model.Payload("AI: x", "evil.svg", "why", true,
                        "upload filename", "the file is served from a path you chose")),
                List.of(), List.of(), "", Instant.EPOCH);
    }

    @Test
    @DisplayName("a model finding survives a save and restart, intact")
    void modelFindingsArePersisted(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        ChecklistItem ai = aiFinding(base).withStatus(ItemStatus.CONFIRMED);
        List<ChecklistItem> all = new java.util.ArrayList<>(base.checklist());
        all.add(ai);
        SidecarStore.save(file, base.templates(), all, Instant.EPOCH);

        List<ChecklistItem> carried = SidecarStore.loadCarried(file);

        assertEquals(1, carried.size(), "only non-rule items are carried; rules regenerate");
        ChecklistItem back = carried.get(0);
        assertEquals("Upload path is attacker-chosen", back.title());
        assertEquals(com.ffffff.spidey.model.Origin.LLM, back.origin());
        assertEquals(ItemStatus.CONFIRMED, back.status());
        assertEquals("evil.svg", back.payloads().get(0).value());
        assertEquals("upload filename", back.payloads().get(0).where(), "placement survives a restart");
        assertEquals("the file is served from a path you chose", back.payloads().get(0).expect());
    }

    @Test
    @DisplayName("a re-analysis keeps model findings, and ranks them instead of leaving them at zero")
    void foldKeepsAndRanksCarriedItems() {
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        ChecklistItem ai = aiFinding(base);

        List<ChecklistItem> folded = SidecarStore.fold(base.checklist(), List.of(ai),
                java.util.Map.of(), base.templatesByKey(), 0);

        ChecklistItem kept = folded.stream().filter(i -> i.id().equals("ai-1")).findFirst().orElseThrow();
        assertTrue(kept.score() > 0, "a model finding used to arrive with score 0 and sink regardless of merit");
        assertEquals(base.checklist().size() + 1, folded.size());
    }

    @Test
    @DisplayName("a carried item whose endpoint vanished from the traffic is dropped")
    void foldDropsOrphans() {
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        ChecklistItem orphan = new ChecklistItem("ai-2", "", "no-such-endpoint", "ssrf", "ai-x",
                "Gone", "", 3, 0.4, 2, 0.0, ItemStatus.TODO, com.ffffff.spidey.model.Origin.LLM,
                List.of(), List.of(), List.of(), "", Instant.EPOCH);

        List<ChecklistItem> folded = SidecarStore.fold(base.checklist(), List.of(orphan),
                java.util.Map.of(), base.templatesByKey(), 0);

        assertTrue(folded.stream().noneMatch(i -> i.id().equals("ai-2")));
    }

    @Test
    @DisplayName("model payloads added to a rule item survive the item being regenerated")
    void modelPayloadsOnRuleItemsSurvive(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        ChecklistItem rule = base.checklist().get(0);
        List<com.ffffff.spidey.model.Payload> withAi = new java.util.ArrayList<>(rule.payloads());
        withAi.add(new com.ffffff.spidey.model.Payload(
                com.ffffff.spidey.model.Payload.MODEL_PREFIX + "tailored", "avatar.php.jpg", "", true));
        ChecklistItem edited = new ChecklistItem(rule.id(), rule.surfaceId(), rule.endpointKey(),
                rule.skillId(), rule.testId(), rule.title(), rule.rationale(), rule.impact(),
                rule.likelihood(), rule.effort(), rule.score(), rule.status(), rule.origin(), withAi,
                rule.references(), rule.owaspTags(), rule.notes(), rule.updated());
        SidecarStore.save(file, base.templates(), List.of(edited), Instant.EPOCH);

        // Re-analysis regenerates the rule item from its skill, without the extra payload...
        List<ChecklistItem> merged = SidecarStore.merge(analyse("/api/v2/profile/1/avatar").checklist(),
                SidecarStore.loadUserState(file));

        // ...and the sidecar puts it back.
        ChecklistItem back = merged.stream().filter(i -> i.id().equals(rule.id())).findFirst().orElseThrow();
        assertTrue(back.payloads().stream().anyMatch(p -> p.value().equals("avatar.php.jpg")),
                "the payload the tester asked a model for must not vanish on re-analysis");
    }

    @Test
    @DisplayName("probe evidence survives a restart, so probe findings survive re-analysis")
    void probeEvidenceRoundTrip(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        HttpExchange evidence = new HttpExchange("probe-1", com.ffffff.spidey.model.Source.SPIDEY_PROBE,
                Instant.EPOCH, true, "GET", "shop.example.com", 443, true, "/.git/HEAD", "",
                List.of(), "", "", 200, List.of(new com.ffffff.spidey.model.Header("Content-Type", "text/plain")),
                "ref: refs/heads/main\n", "text/plain", 0L, 21, null);
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        SidecarStore.save(file, base.templates(), base.checklist(), List.of(evidence), Instant.EPOCH);

        List<HttpExchange> back = SidecarStore.loadProbeEvidence(file);

        assertEquals(1, back.size());
        assertEquals("/.git/HEAD", back.get(0).path());
        assertEquals("ref: refs/heads/main\n", back.get(0).responseBody());
        assertEquals(com.ffffff.spidey.model.Source.SPIDEY_PROBE, back.get(0).source());
    }

    @Test
    @DisplayName("a corrupt or missing file yields no state rather than an exception")
    void toleratesBadInput(@TempDir Path dir) throws IOException {
        assertTrue(SidecarStore.loadUserState(dir.resolve("absent.json")).isEmpty());

        Path corrupt = dir.resolve("corrupt.json");
        Files.writeString(corrupt, "{\"checklist\": [ this is not json");
        assertTrue(SidecarStore.loadUserState(corrupt).isEmpty());

        Path wrongShape = dir.resolve("wrong.json");
        Files.writeString(wrongShape, "[1,2,3]");
        assertTrue(SidecarStore.loadUserState(wrongShape).isEmpty());
    }

    @Test
    @DisplayName("the file is readable JSON a human can review")
    void isReadable(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        AnalysisResult result = analyse("/api/v2/profile/1/avatar");
        SidecarStore.save(file, result.templates(), result.checklist(), Instant.EPOCH);

        String text = Files.readString(file);
        assertTrue(text.contains("\"tool\": \"spidEy\""), text.substring(0, Math.min(200, text.length())));
        assertTrue(text.contains("\"endpoints\""));
        assertTrue(text.contains("/api/v2/profile/{id}/avatar"));
        assertTrue(text.contains("\"checklist\""));
    }

    @Test
    @DisplayName("per-payload results - what the run saw and the tester's verdict - survive a restart")
    void payloadResultsArePersisted(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("s.json");
        AnalysisResult base = analyse("/api/v2/profile/1/avatar");
        var works = new com.ffffff.spidey.model.PayloadResult("php", "shell.php",
                com.ffffff.spidey.model.PayloadResult.Run.DIFFERED, List.of("differs  upload filename  ·  201"),
                Instant.parse("2026-11-03T10:00:00Z"), com.ffffff.spidey.model.PayloadResult.Verdict.WORKS,
                Instant.parse("2026-11-03T10:05:00Z"));
        var unrun = new com.ffffff.spidey.model.PayloadResult("manual", "(manual step)", null, List.of(), null,
                com.ffffff.spidey.model.PayloadResult.Verdict.DOES_NOT_WORK, Instant.parse("2026-11-03T10:06:00Z"));
        SidecarStore.save(file, base.templates(), base.checklist(), List.of(),
                java.util.Map.of("item-1", java.util.Map.of(works.key(), works, unrun.key(), unrun)), Instant.EPOCH);

        var back = SidecarStore.loadPayloadResults(file);

        assertEquals(works, back.get("item-1").get(works.key()));
        assertEquals(unrun, back.get("item-1").get(unrun.key()));
    }
}
