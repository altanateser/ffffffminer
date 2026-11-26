package com.ffffff.miner.js;

import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;

/** Settings owned by the JavaScript and static-file analysers. */
public final class JsSettings {

    public final SettingDefinition<Integer> maxBodyBytes;
    public final SettingDefinition<Boolean> heuristicSecrets;
    public final SettingDefinition<Double> entropyThreshold;
    public final SettingDefinition<Integer> minSecretLength;
    public final SettingDefinition<Boolean> adaptiveEntropy;
    public final SettingDefinition<Boolean> validateSecrets;

    public final SettingDefinition<Boolean> endpointsAggressive;
    public final SettingDefinition<Boolean> endpointsIncludeAssets;
    public final SettingDefinition<Integer> maxEndpoints;

    public final SettingDefinition<Boolean> verifyDependencies;
    public final SettingDefinition<Integer> maxRegistryLookups;
    public final SettingDefinition<Integer> registryTimeoutMs;

    public final SettingDefinition<Integer> maxSourceMapCandidates;

    public JsSettings(SettingsRegistry registry) {
        SettingsRegistry.Registrar js = registry.claim("fm.js.");
        js.section("js", "JavaScript analysis");

        maxBodyBytes = js.add(SettingDefinition.integer(
                "fm.js.max-body-bytes", 10 * 1024 * 1024, 4096, 200 * 1024 * 1024,
                "Maximum body size (bytes)",
                "Larger responses are analysed up to this point rather than skipped - a "
                        + "huge bundle usually still has its secrets near the top."));

        heuristicSecrets = js.add(SettingDefinition.bool(
                "fm.js.heuristic-secrets", true,
                "Report keyword-based secret matches",
                "The low-confidence tier: a keyword such as 'token' or 'password' next to a "
                        + "quoted value. Finds credentials that have no recognisable provider "
                        + "format, at the cost of false positives. Provider-format matches are "
                        + "always reported and are unaffected by this."));

        entropyThreshold = js.add(SettingDefinition.decimal(
                "fm.js.entropy-threshold", 3.5,
                "Entropy threshold (bits/char)",
                "How random a keyword-tier value must look to be reported with Firm rather "
                        + "than Tentative confidence. Only applies to the keyword tier; "
                        + "provider-format matches do not need it."));

        minSecretLength = js.add(SettingDefinition.integer(
                "fm.js.min-secret-length", 8, 1, 512,
                "Minimum secret length",
                "Keyword-tier values shorter than this are discarded. Short high-entropy "
                        + "strings are overwhelmingly minifier output."));

        adaptiveEntropy = js.add(SettingDefinition.bool(
                "fm.js.adaptive-entropy", true,
                "Scale the entropy threshold by value length",
                "A short string cannot reach a high entropy score however random it is - six "
                        + "characters top out around 2.6 bits. With this on, the threshold is "
                        + "scaled to what is achievable at that length, so one setting works "
                        + "for both short and long values."));

        validateSecrets = js.add(SettingDefinition.bool(
                "fm.js.validate-secrets", false,
                "Verify discovered credentials against their provider",
                "Confirms whether a found credential is live, which removes almost all false "
                        + "positives. OFF by default and deliberately so: it transmits your "
                        + "client's credentials to a third party and records them in that "
                        + "provider's logs. Only enable with authorisation."));

        endpointsAggressive = js.add(SettingDefinition.bool(
                "fm.js.endpoints-aggressive", true,
                "Also extract bare quoted API paths",
                "Picks up paths written as plain string literals rather than passed to a "
                        + "recognisable call, which is where much of a modern SPA's surface "
                        + "lives. Restricted to conventional prefixes (/api, /v1, /graphql, "
                        + "/admin and similar) to keep precision usable."));

        endpointsIncludeAssets = js.add(SettingDefinition.bool(
                "fm.js.endpoints-include-assets", false,
                "Include asset paths among endpoints",
                "Keeps .css, .png, .woff and similar. Almost always noise, occasionally "
                        + "useful for mapping a CDN layout."));

        maxEndpoints = js.add(SettingDefinition.integer(
                "fm.js.max-endpoints", 2000, 10, 100_000,
                "Maximum endpoints per file",
                "A large bundle can reference thousands. Extraction stops here rather than "
                        + "growing the finding without bound."));

        verifyDependencies = js.add(SettingDefinition.bool(
                "fm.js.verify-dependencies", true,
                "Check dependency names against public registries",
                "Queries npm, PyPI, RubyGems, Packagist, crates.io and the Go proxy to find "
                        + "names nobody has published. Requests go through Burp's stack, so "
                        + "they honour your upstream proxy and appear in your history. Turn "
                        + "this off for a fully passive scan; the dependency inventory is "
                        + "still reported."));

        maxRegistryLookups = js.add(SettingDefinition.integer(
                "fm.js.max-registry-lookups", 300, 1, 20_000,
                "Registry lookup budget per file",
                "Caps outbound requests per analysed file. Results are cached across the run, "
                        + "so a large bundle costs far fewer lookups than it has dependencies."));

        registryTimeoutMs = js.add(SettingDefinition.integer(
                "fm.js.registry-timeout-ms", 10_000, 1_000, 60_000,
                "Registry request timeout (ms)",
                "A slow registry must not stall a scan. On timeout the package is left "
                        + "unverified rather than being reported as unclaimed."));

        maxSourceMapCandidates = js.add(SettingDefinition.integer(
                "fm.js.max-sourcemap-candidates", 12, 1, 50,
                "Source map locations to try per script",
                "Candidates are ordered by likelihood - the declared sourceMappingURL "
                        + "comment first - and the search stops at the first hit, so the "
                        + "common case costs one request regardless of this value."));
    }
}
