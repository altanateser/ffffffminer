package com.ffffff.spidey;

import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.miner.testing.FakeMontoya;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.lang.reflect.Proxy;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.BooleanSupplier;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Live mode with "In-scope only" on and nothing in Burp's scope - every new project.
 *
 * <p>Regression for what happened against the local lab: requests reached Burp, live mode
 * dropped every one of them as out of scope, and spidEy showed an empty checklist with no
 * hint why. Responses go in through the handler spidEy registers with Burp's proxy, exactly
 * the path real traffic takes.
 */
class LiveScopeNoticeTest {

    @TempDir
    Path dir;

    private final List<String> statuses = new CopyOnWriteArrayList<>();
    private FakeMontoya.Recording burp;
    private TaskManager tasks;
    private SpideyContext context;

    @BeforeEach
    void setUp() {
        MinerLog.Tagged log = new MinerLog(null, 500).tagged("scope");
        SettingsRegistry settings = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("settings.json")), null, log), log);
        tasks = new TaskManager(settings, new CoreSettings(settings), log);
        burp = FakeMontoya.builder().build();
        context = new SpideyContext(burp.api(), log, tasks, new DefaultRegexEngine(log), dir.resolve("skills"),
                new MinerHttpClient(burp.api(), tasks.limiter(), log));
    }

    @AfterEach
    void tearDown() {
        context.shutdown();
        tasks.close();
    }

    @Test
    @DisplayName("out-of-scope traffic is counted and the fix is spelled out")
    void outOfScopeIsExplained() throws Exception {
        context.startLive(true, statuses::add);
        ProxyResponseHandler handler = registeredHandler();

        for (int i = 0; i < 5; i++) {
            deliver(handler, "/page/" + i, false);
        }

        await(() -> context.liveStatus().contains("5 out-of-scope requests ignored"), "the final count");
        String status = context.liveStatus();
        assertTrue(status.contains("127.0.0.1:8088"), status);
        assertTrue(status.contains("Untick In-scope only"), status);
        assertTrue(statuses.stream().anyMatch(s -> s.contains("out-of-scope")),
                "the tab must be told, not just the field updated: " + statuses);
    }

    @Test
    @DisplayName("with In-scope only off, the same traffic is analysed and nothing is reported as ignored")
    void scopeOffAnalysesEverything() throws Exception {
        context.startLive(false, statuses::add);
        ProxyResponseHandler handler = registeredHandler();

        for (int i = 0; i < 5; i++) {
            deliver(handler, "/page/" + i, false);
        }

        await(() -> context.liveStatus().startsWith("live: 5 exchanges"), "a live update over all five");
        assertFalse(context.liveStatus().contains("out-of-scope"), context.liveStatus());
    }

    // ------------------------------------------------------------------ helpers

    private ProxyResponseHandler registeredHandler() {
        Object[] args = burp.firstArgs("Proxy.registerResponseHandler")
                .orElseThrow(() -> new AssertionError("live mode did not register with the proxy"));
        return (ProxyResponseHandler) args[0];
    }

    /** One lab response, as Burp's proxy hands it to a registered handler. */
    private static void deliver(ProxyResponseHandler handler, String path, boolean inScope) {
        Object service = fake(burp.api.montoya.http.HttpService.class,
                Map.of("host", "127.0.0.1", "port", 8088, "secure", false));
        Object request = fake(burp.api.montoya.http.message.requests.HttpRequest.class,
                Map.of("httpService", service, "method", "GET", "pathWithoutQuery", path, "isInScope", inScope));
        InterceptedResponse response = fake(InterceptedResponse.class,
                Map.of("request", request, "statusCode", (short) 200, "messageId", path.hashCode()));
        try {
            handler.handleResponseReceived(response);
        } catch (NullPointerException expected) {
            // Building the "continue" action needs Burp's runtime factory, which a test does
            // not have. The handler has already offered the exchange by then.
        }
    }

    /** An interface whose named methods return the given values and everything else a blank. */
    private static <T> T fake(Class<T> type, Map<String, Object> values) {
        return type.cast(Proxy.newProxyInstance(type.getClassLoader(), new Class<?>[]{type},
                (proxy, method, args) -> {
                    if (values.containsKey(method.getName())) {
                        return values.get(method.getName());
                    }
                    Class<?> r = method.getReturnType();
                    if (r == String.class) {
                        return "";
                    }
                    if (r == List.class) {
                        return List.of();
                    }
                    if (r == boolean.class) {
                        return false;
                    }
                    if (r == int.class) {
                        return 0;
                    }
                    if (r == short.class) {
                        return (short) 0;
                    }
                    if (r == long.class) {
                        return 0L;
                    }
                    return switch (method.getName()) {
                        case "hashCode" -> System.identityHashCode(proxy);
                        case "equals" -> proxy == args[0];
                        default -> null;
                    };
                }));
    }

    private static void await(BooleanSupplier condition, String what) throws InterruptedException {
        long deadline = System.currentTimeMillis() + 10_000;
        while (!condition.getAsBoolean()) {
            if (System.currentTimeMillis() > deadline) {
                throw new AssertionError("timed out waiting for: " + what);
            }
            Thread.sleep(20);
        }
    }
}
