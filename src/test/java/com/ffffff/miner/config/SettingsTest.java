package com.ffffff.miner.config;

import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SettingsTest {

    @TempDir
    Path dir;

    private MinerLog.Tagged log() {
        return new MinerLog(null, 100).tagged("test");
    }

    private SettingsRegistry registry(Path file) {
        return new SettingsRegistry(new SettingsStore(Optional.of(file), null, log()), log());
    }

    @Test
    @DisplayName("values survive a restart - the M2 gate")
    void persistsAcrossRestart() {
        Path file = dir.resolve("settings.json");

        SettingsRegistry first = registry(file);
        first.loadPersisted();
        CoreSettings keys = new CoreSettings(first);
        first.set(keys.threadPoolSize, 32);
        first.set(keys.logLevel, "DEBUG");
        first.set(keys.mirrorToBurpOutput, false);

        assertTrue(Files.exists(file), "settings file should have been written");

        // A completely fresh registry, as after a Burp restart.
        SettingsRegistry second = registry(file);
        second.loadPersisted();
        CoreSettings reloaded = new CoreSettings(second);

        assertEquals(32, second.get(reloaded.threadPoolSize));
        assertEquals("DEBUG", second.get(reloaded.logLevel));
        assertFalse(second.get(reloaded.mirrorToBurpOutput));
    }

    @Test
    @DisplayName("a claimed prefix cannot be claimed twice, or registered outside")
    void namespaceOwnership() {
        SettingsRegistry registry = registry(dir.resolve("s.json"));
        SettingsRegistry.Registrar mine = registry.claim("fm.mine.");

        assertThrows(IllegalStateException.class, () -> registry.claim("fm.mine."));
        assertThrows(IllegalArgumentException.class, () -> registry.claim("bad-prefix"));

        // Registering outside your own prefix is what silently collided upstream.
        assertThrows(IllegalArgumentException.class,
                () -> mine.add(SettingDefinition.bool("fm.other.flag", true, "x", "")));

        mine.add(SettingDefinition.bool("fm.mine.flag", true, "x", ""));
        assertThrows(IllegalStateException.class,
                () -> mine.add(SettingDefinition.bool("fm.mine.flag", true, "x", "")));
    }

    @Test
    @DisplayName("values from disk are coerced into the declared type and clamped to range")
    void coercion() {
        SettingDefinition<Integer> bounded =
                SettingDefinition.integer("fm.t.n", 8, 1, 64, "n", "");
        // JSON only has Long, so an int setting always comes back widened.
        assertEquals(16, bounded.coerce(16L));
        assertEquals(16, bounded.coerce("16"));
        assertEquals(64, bounded.coerce(9999L), "must clamp to max");
        assertEquals(1, bounded.coerce(-5L), "must clamp to min");
        assertEquals(8, bounded.coerce("not a number"), "must fall back to the default");
        assertEquals(8, bounded.coerce(null));

        SettingDefinition<String> choice =
                SettingDefinition.enumerated("fm.t.e", "A", List.of("A", "B"), "e", "");
        assertEquals("B", choice.coerce("B"));
        assertEquals("A", choice.coerce("NOT_AN_OPTION"), "unknown option falls back");
    }

    @Test
    @DisplayName("listeners fire on change only, and only for their prefix")
    void listeners() {
        SettingsRegistry registry = registry(dir.resolve("s.json"));
        CoreSettings keys = new CoreSettings(registry);

        AtomicInteger execChanges = new AtomicInteger();
        AtomicReference<Object> lastValue = new AtomicReference<>();
        registry.addListener("fm.exec.", (key, oldValue, newValue) -> {
            execChanges.incrementAndGet();
            lastValue.set(newValue);
        });

        registry.set(keys.threadPoolSize, 16);
        assertEquals(1, execChanges.get());
        assertEquals(16, lastValue.get());

        registry.set(keys.threadPoolSize, 16); // unchanged
        assertEquals(1, execChanges.get(), "setting the same value must not notify");

        registry.set(keys.logLevel, "WARN"); // different prefix
        assertEquals(1, execChanges.get(), "listener must not see other prefixes");
    }

    @Test
    @DisplayName("a snapshot does not see later edits")
    void snapshotIsImmutable() {
        SettingsRegistry registry = registry(dir.resolve("s.json"));
        CoreSettings keys = new CoreSettings(registry);
        registry.set(keys.threadPoolSize, 8);

        SettingsSnapshot snapshot = registry.snapshot();
        registry.set(keys.threadPoolSize, 64);

        // This is the guarantee that keeps a running scan's behaviour stable.
        assertEquals(8, snapshot.integer(keys.threadPoolSize));
        assertEquals(64, registry.get(keys.threadPoolSize));
    }

    @Test
    @DisplayName("a corrupt settings file falls back to defaults instead of failing the load")
    void corruptFileDegrades() throws Exception {
        Path file = dir.resolve("settings.json");
        Files.writeString(file, "{ this is not json");

        SettingsRegistry registry = registry(file);
        registry.loadPersisted();
        CoreSettings keys = new CoreSettings(registry);

        assertEquals(8, registry.get(keys.threadPoolSize), "should be the declared default");
    }

    @Test
    @DisplayName("reset restores every default and persists")
    void resetToDefaults() {
        Path file = dir.resolve("settings.json");
        SettingsRegistry registry = registry(file);
        CoreSettings keys = new CoreSettings(registry);

        registry.set(keys.threadPoolSize, 99);
        registry.resetToDefaults();
        assertEquals(8, registry.get(keys.threadPoolSize));

        SettingsRegistry reloaded = registry(file);
        reloaded.loadPersisted();
        CoreSettings reloadedKeys = new CoreSettings(reloaded);
        assertEquals(8, reloaded.get(reloadedKeys.threadPoolSize));
    }
}
