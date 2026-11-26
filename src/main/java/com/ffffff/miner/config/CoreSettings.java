package com.ffffff.miner.config;

import com.ffffff.miner.logging.LogLevel;

/**
 * Settings owned by the extension shell. Engines claim their own prefixes
 * ({@code fm.param.}, {@code fm.js.}, {@code fm.passive.}, {@code fm.oast.}).
 */
public final class CoreSettings {

    public final SettingDefinition<String> logLevel;
    public final SettingDefinition<Boolean> mirrorToBurpOutput;
    public final SettingDefinition<Integer> logBufferLines;

    public final SettingDefinition<Integer> threadPoolSize;
    public final SettingDefinition<Integer> perThreadThrottleMs;
    public final SettingDefinition<Integer> requestTimeoutMs;

    public final SettingDefinition<Boolean> pushToSiteMap;

    public CoreSettings(SettingsRegistry registry) {
        SettingsRegistry.Registrar core = registry.claim("fm.core.");
        core.section("core", "General");

        logLevel = core.add(SettingDefinition.ofEnum(
                "fm.core.log-level", LogLevel.INFO, LogLevel.class,
                "Log level",
                "Entries below this level are discarded entirely."));

        mirrorToBurpOutput = core.add(SettingDefinition.bool(
                "fm.core.mirror-to-burp-output", true,
                "Mirror log to Burp's Output tab",
                "Errors always reach Burp's Errors tab. Turn this off to keep the rest in "
                        + "the extension's own Log tab only - Burp's shared output pane is slow, "
                        + "and a busy scan can make Burp itself feel sluggish."));

        logBufferLines = core.add(SettingDefinition.integer(
                "fm.core.log-buffer-lines", 20_000, 1_000, 500_000,
                "Log buffer size (lines)",
                "How many log lines are kept in memory for the Log tab. Oldest are dropped. "
                        + "Takes effect on the next extension load."));

        SettingsRegistry.Registrar exec = registry.claim("fm.exec.");
        exec.section("exec", "Execution");

        threadPoolSize = exec.add(SettingDefinition.integer(
                "fm.exec.thread-pool-size", 8, 1, 256,
                "Thread pool size",
                "Concurrent scan workers. Applied immediately, without a restart."));

        perThreadThrottleMs = exec.add(SettingDefinition.integer(
                "fm.exec.per-thread-throttle-ms", 0, 0, 60_000,
                "Per-thread throttle (ms)",
                "Delay each worker inserts before every request. Raise this instead of "
                        + "lowering the pool size when a target is rate limiting you."));

        requestTimeoutMs = exec.add(SettingDefinition.integer(
                "fm.exec.request-timeout-ms", 15_000, 1_000, 300_000,
                "Request timeout (ms)",
                "Burp's sendRequest is a blocking, non-interruptible call. Without a timeout "
                        + "an unresponsive host would hang extension unload, so this is always applied."));

        SettingsRegistry.Registrar report = registry.claim("fm.report.");
        report.section("report", "Reporting");

        pushToSiteMap = report.add(SettingDefinition.bool(
                "fm.report.push-to-sitemap", false,
                "Also push findings to Burp's site map",
                "Community has no Issues view, but api.siteMap().add() is not Professional-gated, "
                        + "so findings may still show up there. Best effort: if it fails once, it is "
                        + "disabled for the session."));
    }
}
