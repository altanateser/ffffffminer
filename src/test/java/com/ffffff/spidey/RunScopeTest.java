package com.ffffff.spidey;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.TaskHandle;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.miner.testing.FakeMontoya;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * "Run this item" against a target outside Burp's scope - the local lab, in a new project.
 *
 * <p>Regression for a run that was confirmed, refused, and reported as "0 sent, 0 differed":
 * the scope is now known before the tester is asked, and adding the target sends exactly
 * that origin to Burp.
 */
class RunScopeTest {

    @TempDir
    Path dir;

    private final AtomicBoolean inScope = new AtomicBoolean(false);
    private FakeMontoya.Recording burp;
    private TaskManager tasks;
    private SpideyContext context;

    @BeforeEach
    void setUp() throws Exception {
        MinerLog.Tagged log = new MinerLog(null, 200).tagged("scope");
        SettingsRegistry settings = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("settings.json")), null, log), log);
        tasks = new TaskManager(settings, new CoreSettings(settings), log);
        burp = FakeMontoya.builder()
                .on("Scope.isInScope", args -> inScope.get())
                .on("Scope.includeInScope", args -> {
                    inScope.set(true);
                    return null;
                })
                .build();
        context = new SpideyContext(burp.api(), log, tasks, new DefaultRegexEngine(log), dir.resolve("skills"),
                new MinerHttpClient(burp.api(), tasks.limiter(), log));
        TaskHandle handle = context.analyzeExchanges(List.of(
                Fixtures.post("/login").form("username=ada&password=lab").at("127.0.0.1", 8088, false).build()),
                m -> {
                });
        long deadline = System.currentTimeMillis() + 10_000;
        while (!handle.state().isTerminal() && System.currentTimeMillis() < deadline) {
            Thread.sleep(10);
        }
    }

    @AfterEach
    void tearDown() {
        context.shutdown();
        tasks.close();
    }

    @Test
    @DisplayName("the lab is out of scope before the run, and adding it sends exactly its origin")
    void scopeIsKnownBeforeTheRun() {
        ChecklistItem item = context.result().checklist().getFirst();

        assertEquals("http://127.0.0.1:8088", context.targetOf(item));
        assertFalse(context.inScope(item), "a new project's scope is empty");

        assertTrue(context.addToScope(context.targetOf(item)));
        assertEquals("http://127.0.0.1:8088/", burp.firstArgs("Scope.includeInScope").orElseThrow()[0]);
        assertTrue(context.inScope(item));
    }

    @Test
    @DisplayName("the tree's scope item knows the origins under a node and which are already in scope")
    void originsUnderANode() {
        java.util.Set<String> keys = context.result().templates().stream()
                .map(com.ffffff.spidey.model.EndpointTemplate::key)
                .collect(java.util.stream.Collectors.toSet());
        assertEquals(List.of("http://127.0.0.1:8088"), context.originsOf(keys));
        assertFalse(context.originInScope("http://127.0.0.1:8088"));
        context.addToScope("http://127.0.0.1:8088");
        assertTrue(context.originInScope("http://127.0.0.1:8088"));
    }
}
