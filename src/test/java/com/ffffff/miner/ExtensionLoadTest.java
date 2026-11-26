package com.ffffff.miner;

import burp.api.montoya.core.BurpSuiteEdition;
import com.ffffff.miner.testing.FakeMontoya;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.awt.Component;
import java.nio.file.Files;
import java.util.List;
import java.nio.file.Path;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The M1 gate, automated: bootstrap must complete, register its UI and unload handler,
 * log nothing to the error stream, and survive repeated load/unload cycles.
 */
class ExtensionLoadTest {

    @TempDir
    Path home;

    private String previousHome;

    @BeforeEach
    void redirectHome() {
        previousHome = System.setProperty(Branding.HOME_PROPERTY, home.toString());
        System.setProperty("java.awt.headless", "true");
    }

    @AfterEach
    void restoreHome() {
        if (previousHome == null) {
            System.clearProperty(Branding.HOME_PROPERTY);
        } else {
            System.setProperty(Branding.HOME_PROPERTY, previousHome);
        }
    }

    private FakeMontoya.Recording loadOnce() {
        FakeMontoya.Recording rec = FakeMontoya.builder()
                .edition(BurpSuiteEdition.COMMUNITY_EDITION)
                .versionText("Burp Suite Community Edition 2026.7.1")
                .build();
        new FfffffMinerExtension().initialize(rec.api());
        return rec;
    }

    @Test
    @DisplayName("initialize() completes without logging an error")
    void loadsCleanly() {
        FakeMontoya.Recording rec = assertDoesNotThrow(this::loadOnce);
        assertTrue(rec.errors().isEmpty(),
                () -> "extension logged errors during load: " + rec.errors());
    }

    @Test
    @DisplayName("registers name, suite tab and unloading handler")
    void registersEverything() {
        FakeMontoya.Recording rec = loadOnce();

        assertEquals(1, rec.countCalls("Extension.setName"));
        assertEquals(Branding.NAME, rec.firstArgs("Extension.setName").orElseThrow()[0]);

        // Two tabs: the miner, and spidEy. They are separate because they answer different
        // questions - "what did you miss on this request" versus "what should you be testing".
        assertEquals(2, rec.countCalls("UserInterface.registerSuiteTab"));
        List<String> tabNames = rec.allArgs("UserInterface.registerSuiteTab").stream()
                .map(args -> String.valueOf(args[0])).toList();
        assertTrue(tabNames.contains(Branding.TAB_CAPTION), () -> "tabs registered: " + tabNames);
        assertTrue(tabNames.contains("spidEy"), () -> "tabs registered: " + tabNames);
        for (Object[] args : rec.allArgs("UserInterface.registerSuiteTab")) {
            assertInstanceOf(Component.class, args[1], "suite tab component must be a Component");
        }

        assertEquals(1, rec.countCalls("Extension.registerUnloadingHandler"));
    }

    @Test
    @DisplayName("banner reports edition, capabilities and home directory")
    void logsBanner() {
        FakeMontoya.Recording rec = loadOnce();

        String banner = rec.output().stream()
                .filter(l -> l.contains("home="))
                .findFirst()
                .orElseThrow(() -> new AssertionError("no banner logged; output=" + rec.output()));

        assertTrue(banner.contains("Community Edition"), banner);
        // Community must report every Pro capability as absent.
        assertTrue(banner.contains("scanner=no"), banner);
        assertTrue(banner.contains("collaborator=no"), banner);
        assertTrue(banner.contains("requestEngine=no"), banner);
        assertTrue(banner.contains("projectPersistence=no"), banner);
        assertTrue(banner.contains(home.toString()), banner);
    }

    @Test
    @DisplayName("creates the data directory")
    void createsHome() {
        loadOnce();
        assertTrue(Files.isDirectory(home), "data directory should exist after load");
    }

    @Test
    @DisplayName("Professional is detected and unlocks native capabilities")
    void detectsProfessional() {
        FakeMontoya.Recording rec = FakeMontoya.builder()
                .edition(BurpSuiteEdition.PROFESSIONAL)
                .versionText("Burp Suite Professional 2026.7.1")
                .build();
        new FfffffMinerExtension().initialize(rec.api());

        String banner = rec.output().stream()
                .filter(l -> l.contains("home="))
                .findFirst()
                .orElseThrow();
        assertTrue(banner.contains("scanner=yes"), banner);
        assertTrue(banner.contains("collaborator=yes"), banner);
        assertTrue(rec.errors().isEmpty(), () -> "errors: " + rec.errors());
    }

    @Test
    @DisplayName("survives 5 load/unload cycles, and shutdown is idempotent")
    void survivesReloadCycles() {
        for (int i = 0; i < 5; i++) {
            FakeMontoya.Recording rec = FakeMontoya.builder()
                    .edition(BurpSuiteEdition.COMMUNITY_EDITION)
                    .versionText("Burp Suite Community Edition 2026.7.1")
                    .build();

            MinerContext context = MinerContext.bootstrap(rec.api());
            context.shutdown();
            context.shutdown(); // must be a no-op, not a second teardown

            assertTrue(rec.errors().isEmpty(),
                    () -> "cycle logged errors: " + rec.errors());
            assertEquals(1, rec.output().stream()
                    .filter(l -> l.contains("unloaded cleanly")).count(),
                    "shutdown must be idempotent");
        }
    }

    @Test
    @DisplayName("an unwritable data directory degrades instead of failing the load")
    void degradesWhenHomeUnavailable() throws Exception {
        // Point the home at a path whose parent is a regular file, so createDirectories
        // cannot succeed.
        Path blocker = home.resolve("blocker");
        Files.writeString(blocker, "not a directory");
        System.setProperty(Branding.HOME_PROPERTY, blocker.resolve("nested").toString());

        FakeMontoya.Recording rec = FakeMontoya.builder()
                .edition(BurpSuiteEdition.COMMUNITY_EDITION)
                .build();

        assertDoesNotThrow(() -> new FfffffMinerExtension().initialize(rec.api()));

        // It must say so loudly, but still finish loading and register both tabs.
        assertEquals(2, rec.countCalls("UserInterface.registerSuiteTab"));
        assertTrue(rec.errors().stream().anyMatch(e -> e.contains("data directory")),
                () -> "expected a data-directory error, got: " + rec.errors());
    }
}
