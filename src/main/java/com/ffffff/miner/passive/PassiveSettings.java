package com.ffffff.miner.passive;

import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;

import java.util.List;

/** Settings for the always-on passive analysis engine. */
public final class PassiveSettings {

    /** How strictly traffic is filtered before analysis. */
    public enum ScopeMode {
        /** Only URLs in Burp's Target scope. */
        SUITE_SCOPE,
        /** Everything, including third-party CDNs and analytics. */
        EVERYTHING,
        /** Nothing; equivalent to switching the engine off. */
        NONE
    }

    public final SettingDefinition<Boolean> enabled;
    public final SettingDefinition<String> scopeMode;
    public final SettingDefinition<Boolean> includeProxyOnly;
    public final SettingDefinition<Integer> queueCapacity;
    public final SettingDefinition<Integer> workerThreads;
    public final SettingDefinition<Integer> dedupCacheSize;
    public final SettingDefinition<Integer> minBodyBytes;

    public PassiveSettings(SettingsRegistry registry) {
        SettingsRegistry.Registrar passive = registry.claim("fm.passive.");
        passive.section("passive", "Passive analysis");

        enabled = passive.add(SettingDefinition.bool(
                "fm.passive.enabled", true,
                "Analyse traffic automatically",
                "Burp Community has no passive scanner, so this is the replacement: every "
                        + "in-scope response you browse is analysed for secrets, endpoints and "
                        + "framework artifacts as it arrives. Analysis is local - nothing is "
                        + "sent anywhere. Turn it off for a fully on-demand workflow."));

        scopeMode = passive.add(SettingDefinition.ofEnum(
                "fm.passive.scope", ScopeMode.SUITE_SCOPE, ScopeMode.class,
                "Which traffic to analyse",
                "SUITE_SCOPE follows Burp's Target scope, which is almost always what you "
                        + "want - EVERYTHING includes third-party CDNs, analytics and ad "
                        + "networks you are not testing and may not be authorised to test."));

        includeProxyOnly = passive.add(SettingDefinition.bool(
                "fm.passive.proxy-only", true,
                "Only analyse Proxy traffic",
                "Restricts analysis to what you browse. With this off, Repeater and Target "
                        + "traffic is analysed too. Requests made by extensions are never "
                        + "analysed either way - that would make the engine feed itself."));

        queueCapacity = passive.add(SettingDefinition.integer(
                "fm.passive.queue-capacity", 2048, 16, 100_000,
                "Analysis queue size",
                "Responses waiting to be analysed. When full, the oldest are dropped and "
                        + "counted rather than growing the heap - heavy browsing should "
                        + "degrade visibly, not silently."));

        workerThreads = passive.add(SettingDefinition.integer(
                "fm.passive.worker-threads", Math.max(2, Runtime.getRuntime().availableProcessors() / 2),
                1, 64,
                "Analysis threads",
                "Analysis runs off Burp's own threads so browsing is never slowed by it."));

        dedupCacheSize = passive.add(SettingDefinition.integer(
                "fm.passive.dedup-cache-size", 20_000, 100, 1_000_000,
                "Response cache size",
                "Remembers hashes of already-analysed response bodies. A bundle re-served on "
                        + "every page load is analysed once, not once per navigation."));

        minBodyBytes = passive.add(SettingDefinition.integer(
                "fm.passive.min-body-bytes", 64, 0, 1_000_000,
                "Minimum body size to analyse",
                "Skips tiny responses, which cannot contain anything worth finding."));
    }

    /** Names of the scope modes, for the settings UI. */
    public static List<String> scopeModeNames() {
        return java.util.Arrays.stream(ScopeMode.values()).map(Enum::name).toList();
    }
}
