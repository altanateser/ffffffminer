package com.ffffff.spidey.skill;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.spidey.rules.AnalysisResult;
import com.ffffff.spidey.rules.RuleEngine;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The skills directory as it exists on a real machine: copies on disk overriding the built-ins.
 *
 * <p>Every other skill test loads the pack straight from the jar. That is how three fixed skills
 * shipped while Burp kept running their stale copies - the path the tester actually uses was the
 * one no test touched.
 */
class SkillSyncTest {

    private static byte[] builtIn(String name) throws IOException {
        try (InputStream in = SkillLoader.class.getResourceAsStream("/spidey/skills/" + name)) {
            return in.readAllBytes();
        }
    }

    private static byte[] legacyCors() throws IOException {
        try (InputStream in = SkillSyncTest.class.getResourceAsStream("/spidey/legacy/cors.md")) {
            return in.readAllBytes();
        }
    }

    @Test
    @DisplayName("a fresh directory gets every built-in and a manifest")
    void freshInstall(@TempDir Path dir) throws IOException {
        SkillLoader.SyncReport report = SkillLoader.syncBuiltIns(dir);

        assertEquals(SkillLoader.builtInNames().size(), report.added().size());
        assertTrue(Files.exists(dir.resolve(SkillLoader.MANIFEST)));
        assertTrue(report.updated().isEmpty());
    }

    @Test
    @DisplayName("regression: the stale August cors.md is recognised and replaced")
    void legacyCopyIsUpdated(@TempDir Path dir) throws IOException {
        Files.write(dir.resolve("cors.md"), legacyCors());

        SkillLoader.SyncReport report = SkillLoader.syncBuiltIns(dir);

        assertTrue(report.updated().contains("cors.md"), "the untouched old copy must be replaced: " + report);
        assertTrue(java.util.Arrays.equals(builtIn("cors.md"), Files.readAllBytes(dir.resolve("cors.md"))));
    }

    @Test
    @DisplayName("regression: through the real disk path, cors no longer fires on a form POST")
    void diskPathRunsTheFixedSkill(@TempDir Path dir) throws IOException {
        Files.write(dir.resolve("cors.md"), legacyCors());
        SkillLoader.syncBuiltIns(dir);

        RuleEngine engine = RuleEngine.compile(SkillLoader.load(dir).skills(),
                new DefaultRegexEngine(new MinerLog(null, 200).tagged("t")));
        AnalysisResult result = engine.analyze(List.of(Fixtures.post("/login").form("u=a&p=b")
                .reqHeader("Origin", "https://shop.example.com").responseType("text/html").build()));

        assertTrue(result.surfaces().stream().noneMatch(s -> s.skillId().equals("cors")),
                "an Origin header on a form POST is not a CORS policy - this is what Burp showed");
    }

    @Test
    @DisplayName("an untouched copy spidEy wrote earlier is updated when the built-in changes")
    void manifestTrackedCopyIsUpdated(@TempDir Path dir) throws IOException {
        SkillLoader.syncBuiltIns(dir);
        // Simulate an older built-in that spidEy itself wrote: content and manifest agree.
        String older = "---\nid: jwt\nmatch:\n  any:\n    - request.method: GET\nchecklist:\n  - id: x\n---\nold\n";
        Files.writeString(dir.resolve("jwt.md"), older);
        rewriteManifestEntry(dir, "jwt.md", SkillLoader.sha256(older.getBytes(StandardCharsets.UTF_8)));

        SkillLoader.SyncReport report = SkillLoader.syncBuiltIns(dir);

        assertTrue(report.updated().contains("jwt.md"), report.toString());
        assertTrue(java.util.Arrays.equals(builtIn("jwt.md"), Files.readAllBytes(dir.resolve("jwt.md"))));
    }

    @Test
    @DisplayName("an edited copy is never overwritten - and is reported when the built-in moved on")
    void editsAreKept(@TempDir Path dir) throws IOException {
        SkillLoader.syncBuiltIns(dir);
        String edited = new String(builtIn("ssrf.md"), StandardCharsets.UTF_8) + "\n<!-- my tuning -->\n";
        Files.writeString(dir.resolve("ssrf.md"), edited);

        SkillLoader.SyncReport quiet = SkillLoader.syncBuiltIns(dir);
        assertEquals(edited, Files.readString(dir.resolve("ssrf.md")), "an edit must survive every start");
        assertFalse(quiet.keptEdited().contains("ssrf.md"),
                "the built-in has not changed since, so there is nothing to compare");

        rewriteManifestEntry(dir, "ssrf.md", "0".repeat(64));
        SkillLoader.SyncReport changed = SkillLoader.syncBuiltIns(dir);
        assertEquals(edited, Files.readString(dir.resolve("ssrf.md")));
        assertTrue(changed.keptEdited().contains("ssrf.md"), "the tester must be told to compare: " + changed);
    }

    @Test
    @DisplayName("a legacy file that matches no known version is treated as an edit")
    void unknownLegacyContentIsKept(@TempDir Path dir) throws IOException {
        Files.writeString(dir.resolve("csrf.md"), "---\nid: csrf\n---\nmine\n");

        SkillLoader.syncBuiltIns(dir);

        assertEquals("---\nid: csrf\n---\nmine\n", Files.readString(dir.resolve("csrf.md")));
    }

    @Test
    @DisplayName("the legacy list never names a current built-in")
    void legacyListIsHistoryOnly() throws IOException {
        String list;
        try (InputStream in = SkillLoader.class.getResourceAsStream("/spidey/skills/previous-builtins.txt")) {
            list = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        for (String name : SkillLoader.builtInNames()) {
            assertFalse(list.contains(SkillLoader.sha256(builtIn(name))),
                    name + "'s current hash is listed as a previous version");
        }
    }

    @Test
    @DisplayName("a retired built-in is removed if untouched, and kept if the tester edited it")
    void retiredBuiltInsAreCleanedUp(@TempDir Path dir) throws IOException {
        SkillLoader.syncBuiltIns(dir);
        String old = "---\nid: session-cookie-secure\nmatch:\n  any:\n    - request.method: GET\nchecklist:\n"
                + "  - id: x\n---\nretired\n";
        String edited = old.replace("retired", "my own version");
        Files.writeString(dir.resolve("session-cookie-secure.md"), old);
        Files.writeString(dir.resolve("session-cookie-httponly.md"), edited);
        Path manifest = dir.resolve(SkillLoader.MANIFEST);
        Files.writeString(manifest, Files.readString(manifest)
                + SkillLoader.sha256(old.getBytes(StandardCharsets.UTF_8)) + " session-cookie-secure.md\n"
                + SkillLoader.sha256(old.getBytes(StandardCharsets.UTF_8)) + " session-cookie-httponly.md\n");

        SkillLoader.SyncReport report = SkillLoader.syncBuiltIns(dir);

        assertEquals(List.of("session-cookie-secure.md"), report.removed());
        assertFalse(Files.exists(dir.resolve("session-cookie-secure.md")), "the untouched copy is gone");
        assertTrue(Files.exists(dir.resolve("session-cookie-httponly.md")), "the edited copy is the tester's");
    }

    private static void rewriteManifestEntry(Path dir, String name, String hash) throws IOException {
        Path manifest = dir.resolve(SkillLoader.MANIFEST);
        List<String> lines = Files.readAllLines(manifest).stream()
                .map(l -> l.endsWith(" " + name) ? hash + " " + name : l).toList();
        Files.write(manifest, lines);
    }
}
