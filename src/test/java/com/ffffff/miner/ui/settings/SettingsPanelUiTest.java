package com.ffffff.miner.ui.settings;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SettingsPanelUiTest {

    @TempDir
    Path dir;

    @Test
    @DisplayName("no label or description uses HTML markup")
    void noHtmlInSettingsText() {
        // Burp sets Swing's html.disable property, so a JLabel starting with "<html>"
        // renders the tags literally. Any HTML that creeps into a setting's text would
        // show up as visible markup in the Settings tab.
        MinerLog.Tagged log = new MinerLog(null, 100).tagged("test");
        SettingsRegistry registry = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("s.json")), null, log), log);
        new CoreSettings(registry);

        for (SettingDefinition<?> d : registry.definitions()) {
            assertFalse(d.label().contains("<"), "HTML in label of " + d.key() + ": " + d.label());
            assertFalse(d.description().contains("<"),
                    "HTML in description of " + d.key() + ": " + d.description());
        }
    }

    @Test
    @DisplayName("wrap breaks on word boundaries and respects the column limit")
    void wrapsOnWords() {
        List<String> lines = SettingsPanelUi.wrap(
                "the quick brown fox jumps over the lazy dog", 12);

        assertEquals(List.of("the quick", "brown fox", "jumps over", "the lazy dog"), lines);
        for (String line : lines) {
            assertFalse(line.startsWith(" "), "no leading space: '" + line + "'");
            assertFalse(line.endsWith(" "), "no trailing space: '" + line + "'");
        }
    }

    @Test
    @DisplayName("wrap keeps an over-long word intact rather than splitting it")
    void wrapKeepsLongWords() {
        // Splitting a long path or a key name mid-token makes it uncopyable.
        List<String> lines = SettingsPanelUi.wrap("short /a/very/long/path/that/exceeds/the/limit", 10);
        assertTrue(lines.contains("/a/very/long/path/that/exceeds/the/limit"), lines.toString());
    }

    @Test
    @DisplayName("wrap handles empty and whitespace-only input")
    void wrapHandlesEmpty() {
        assertEquals(List.of(""), SettingsPanelUi.wrap("", 20));
        assertEquals(List.of(""), SettingsPanelUi.wrap("   \n  ", 20));
    }

    @Test
    @DisplayName("wrap collapses runs of whitespace")
    void wrapCollapsesWhitespace() {
        assertEquals(List.of("a b c"), SettingsPanelUi.wrap("a   b\n\nc", 40));
    }
}
