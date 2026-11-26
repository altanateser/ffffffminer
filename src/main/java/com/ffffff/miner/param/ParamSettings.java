package com.ffffff.miner.param;

import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;

/** Settings owned by the parameter-mining engine. */
public final class ParamSettings {

    public final SettingDefinition<Integer> baselineSamples;
    public final SettingDefinition<Integer> maxBucketSize;
    public final SettingDefinition<Integer> forcedBucketSize;
    public final SettingDefinition<Integer> minStability;
    public final SettingDefinition<Integer> maxFindings;
    public final SettingDefinition<Integer> maxRequestsPerScan;
    public final SettingDefinition<Integer> maxNameLength;

    public final SettingDefinition<Boolean> useBundledWordlist;
    public final SettingDefinition<Boolean> harvestFromTraffic;
    public final SettingDefinition<Boolean> useBonusWordlist;
    public final SettingDefinition<Boolean> useCustomWordlist;
    public final SettingDefinition<String> customWordlistPath;
    public final SettingDefinition<Boolean> skipBoringHeaders;

    public final SettingDefinition<Boolean> headerUnderscoreVariants;
    public final SettingDefinition<Boolean> headerXPrefixVariants;
    public final SettingDefinition<Boolean> headerPascalCase;
    public final SettingDefinition<Boolean> headerLowercase;

    public ParamSettings(SettingsRegistry registry) {
        SettingsRegistry.Registrar param = registry.claim("fm.param.");
        param.section("param", "Parameter mining");

        baselineSamples = param.add(SettingDefinition.integer(
                "fm.param.baseline-samples", 4, 2, 50,
                "Baseline samples",
                "How many times the unmodified request is sent before mining starts. More "
                        + "samples means noisy features are identified and excluded more "
                        + "reliably, at the cost of a slower start."));

        maxBucketSize = param.add(SettingDefinition.integer(
                "fm.param.max-bucket-size", 4096, 1, 65_536,
                "Maximum names per request",
                "The engine grows batches until the target objects, up to this ceiling. "
                        + "Larger batches mean fewer requests; too large and the target "
                        + "rejects them, which the engine then has to detect and back off from."));

        forcedBucketSize = param.add(SettingDefinition.integer(
                "fm.param.forced-bucket-size", 0, 0, 65_536,
                "Fixed names per request (0 = adaptive)",
                "Overrides adaptive sizing entirely. Useful against a target with a known "
                        + "hard limit, where probing for it wastes requests."));

        minStability = param.add(SettingDefinition.integer(
                "fm.param.min-stability", 6, 1, 39,
                "Minimum stable response features",
                "If fewer than this many response features stay constant across identical "
                        + "requests, the target is too noisy to mine and the scan aborts with "
                        + "a reason rather than reporting guesses."));

        maxFindings = param.add(SettingDefinition.integer(
                "fm.param.max-findings", 50, 1, 10_000,
                "Maximum findings per scan",
                "A stop so a misbehaving target cannot produce endless results."));

        maxRequestsPerScan = param.add(SettingDefinition.integer(
                "fm.param.max-requests", 5000, 10, 1_000_000,
                "Request budget per scan",
                "Hard ceiling on requests sent to one target by one scan. Reached only if "
                        + "something is going wrong; bucketing normally needs far fewer."));

        maxNameLength = param.add(SettingDefinition.integer(
                "fm.param.max-name-length", 32, 4, 256,
                "Maximum candidate name length",
                "Longer candidates are dropped. Names harvested from traffic can otherwise "
                        + "include entire values."));

        useBundledWordlist = param.add(SettingDefinition.bool(
                "fm.param.use-bundled-wordlist", true,
                "Use the bundled wordlist",
                "6,500 curated parameter names and 1,200 header names, from param-miner."));

        harvestFromTraffic = param.add(SettingDefinition.bool(
                "fm.param.harvest-from-traffic", true,
                "Harvest candidate names from the response",
                "Pulls names out of the target's own JSON keys, form fields and JavaScript "
                        + "identifiers, and tests those first. Consistently the highest-yield "
                        + "source - the application already tells you what it calls things."));

        useBonusWordlist = param.add(SettingDefinition.bool(
                "fm.param.use-bonus-wordlist", false,
                "Also try the bonus wordlist",
                "Adds PHP function names and the opposite category's list. Many more "
                        + "requests for a small extra yield."));

        useCustomWordlist = param.add(SettingDefinition.bool(
                "fm.param.use-custom-wordlist", false,
                "Use a custom wordlist",
                "Reads additional names from a file, one per line. Tried before the bundled "
                        + "lists."));

        customWordlistPath = param.add(SettingDefinition.path(
                "fm.param.custom-wordlist-path", "",
                "Custom wordlist file",
                "One name per line. Blank lines and lines starting with # are ignored."));

        skipBoringHeaders = param.add(SettingDefinition.bool(
                "fm.param.skip-boring-headers", true,
                "Skip headers every site has",
                "Excludes Host, User-Agent, Cookie and similar, which are always accepted "
                        + "and so tell you nothing."));

        headerXPrefixVariants = param.add(SettingDefinition.bool(
                "fm.param.header-x-prefix", true,
                "Try headers with and without an x- prefix",
                "An application reading X-Original-Url may equally read Original-Url. "
                        + "Doubles the header candidate list."));

        headerUnderscoreVariants = param.add(SettingDefinition.bool(
                "fm.param.header-underscore", false,
                "Try underscore spellings of header names",
                "Some stacks normalise dashes to underscores, and nginx drops underscore "
                        + "headers by default - which is itself worth discovering."));

        headerPascalCase = param.add(SettingDefinition.bool(
                "fm.param.header-pascal-case", false,
                "Try Hyphenated-Pascal-Case header names",
                "A few frameworks match header names case-sensitively."));

        headerLowercase = param.add(SettingDefinition.bool(
                "fm.param.header-lowercase", true,
                "Send header names in lowercase",
                "HTTP/2 requires lowercase header names, and HTTP/1.1 treats them case- "
                        + "insensitively, so this is normally what you want."));
    }
}
