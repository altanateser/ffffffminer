package com.ffffff.miner.param;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.config.SettingsSnapshot;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.engine.BucketSearch;
import com.ffffff.miner.param.engine.HttpProbeSender;
import com.ffffff.miner.param.insertion.InsertionPoint;
import com.ffffff.miner.param.insertion.ParamType;
import com.ffffff.miner.param.wordlist.HeaderNameExpander;
import com.ffffff.miner.param.wordlist.Keysmith;
import com.ffffff.miner.param.wordlist.Wordlists;
import com.ffffff.miner.store.LiveEvidenceRef;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Discovers hidden parameters, headers and cookies on a request.
 *
 * <p>One instance per {@link ParamType}; each registers itself as its own menu entry.
 * Assembles the candidate list, runs {@link BucketSearch}, and turns what it finds into
 * findings.
 */
public final class ParamGuessScan {

    private final ParamType type;
    private final MinerHttpClient http;
    private final Wordlists wordlists;
    private final ParamSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public ParamGuessScan(ParamType type, MinerHttpClient http, Wordlists wordlists,
                          ParamSettings settings, FindingSink sink, MinerLog.Tagged log) {
        this.type = type;
        this.http = http;
        this.wordlists = wordlists;
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder("param.guess." + type.name().toLowerCase(Locale.ROOT),
                        "Guess " + type.displayName() + "s")
                .group(FindingType.Group.PARAM_MINING)
                .order(10 + type.ordinal())
                .requires(ScanDescriptor.Requirement.REQUEST)
                .expandsSiteMap(false)
                .settingsPrefix("fm.param.")
                .description("Sends batches of candidate names and uses response differences "
                        + "to binary-search for the ones the application accepts. Costs on the "
                        + "order of log2(n) requests rather than n.")
                .launcher(this::run)
                .build();
    }

    private void run(ScanRequest request) {
        SettingsSnapshot config = request.settings();
        BucketSearch search = new BucketSearch(log);

        for (ScanTarget target : request.targets()) {
            request.handle().cancellation().check();
            mineOne(search, target, request, config);
            request.handle().advance();
        }
    }

    private void mineOne(BucketSearch search, ScanTarget target, ScanRequest request,
                         SettingsSnapshot config) {
        List<String> candidates = buildCandidates(target, config);
        if (candidates.isEmpty()) {
            log.warn("no candidate names to test for " + type + " on " + target.url()
                    + "; check the wordlist settings");
            return;
        }

        // A per-scan canary that will not collide with anything already on the page.
        String canary = "am" + Long.toString(
                Math.abs((long) (target.url() + type + System.nanoTime()).hashCode()), 36);

        MinerHttpClient.Budget budget =
                new MinerHttpClient.Budget(config.integer(settings.maxRequestsPerScan));

        HttpProbeSender sender = new HttpProbeSender(
                http, target.message().request(), target.host(),
                InsertionPoint.forType(type), canary,
                15_000, budget, request.handle().cancellation(), log);

        BucketSearch.Config searchConfig = new BucketSearch.Config(
                canary,
                config.integer(settings.baselineSamples),
                type.seedBucketSize(),
                Math.min(config.integer(settings.maxBucketSize),
                        InsertionPoint.forType(type).capacity()),
                config.integer(settings.forcedBucketSize),
                config.integer(settings.minStability),
                config.integer(settings.maxFindings));

        request.handle().setTotal(candidates.size());
        request.handle().setMessage("testing " + candidates.size() + " " + type.displayName() + "s");
        log.info("mining " + candidates.size() + " " + type.displayName()
                + " candidate(s) on " + target.url());

        Set<String> needsExtraCare = wordlists.wafParams();

        BucketSearch.Result result = search.run(sender, searchConfig, candidates,
                request.handle().cancellation(),
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String name, HttpRequestResponse evidence,
                                             List<String> differences) {
                        report(target, name, evidence, differences, needsExtraCare.contains(name));
                        request.handle().countFinding();
                    }

                    @Override
                    public void onAborted(String reason) {
                        reportAbort(target, reason);
                    }
                },
                tested -> {
                    request.handle().advance(0);
                    request.handle().countRequest();
                });

        log.info(type + " mining on " + target.url() + " finished: " + result.stats());
        request.handle().setMessage(result.stats().toString());
    }

    /**
     * Builds the candidate list.
     *
     * <p>Order matters and is not arbitrary: names harvested from the target's own
     * response go first because they are far more likely to hit, and a hit early means
     * the rest of the list is still eliminated in bulk rather than one at a time.
     */
    private List<String> buildCandidates(ScanTarget target, SettingsSnapshot config) {
        Set<String> candidates = new LinkedHashSet<>();
        int maxLength = config.integer(settings.maxNameLength);

        if (config.bool(settings.useCustomWordlist)) {
            String path = config.string(settings.customWordlistPath);
            if (!path.isBlank()) {
                candidates.addAll(wordlists.loadFile(Path.of(path)));
            }
        }

        if (config.bool(settings.harvestFromTraffic) && target.hasResponse()) {
            try {
                String body = target.message().response().bodyToString();
                candidates.addAll(Keysmith.harvest(body, maxLength, 5_000));
            } catch (RuntimeException e) {
                log.debug("could not harvest names from " + target.url() + ": " + e);
            }
        }

        if (config.bool(settings.useBundledWordlist)) {
            candidates.addAll(type == ParamType.HEADER
                    ? wordlists.load(Wordlists.Bundled.HEADERS)
                    : wordlists.load(Wordlists.Bundled.PARAMS));
        }

        if (config.bool(settings.useBonusWordlist)) {
            candidates.addAll(wordlists.load(Wordlists.Bundled.FUNCTIONS));
            candidates.addAll(type == ParamType.HEADER
                    ? wordlists.load(Wordlists.Bundled.PARAMS)
                    : wordlists.load(Wordlists.Bundled.HEADERS));
        }

        List<String> filtered = new ArrayList<>(candidates.size());
        for (String name : candidates) {
            if (!name.isEmpty() && name.length() <= maxLength) {
                filtered.add(name);
            }
        }

        if (type == ParamType.HEADER) {
            HeaderNameExpander.Options options = new HeaderNameExpander.Options(
                    config.bool(settings.headerUnderscoreVariants),
                    config.bool(settings.headerXPrefixVariants),
                    config.bool(settings.headerPascalCase),
                    config.bool(settings.headerLowercase));
            Set<String> exclusions = config.bool(settings.skipBoringHeaders)
                    ? wordlists.boringHeaders()
                    : Set.of();
            filtered = HeaderNameExpander.expand(filtered, options, exclusions);
        }
        return filtered;
    }

    private void report(ScanTarget target, String name, HttpRequestResponse evidence,
                        List<String> differences, boolean wafProne) {
        List<Evidence> rows = new ArrayList<>();
        rows.add(Evidence.of(name, "accepted as a " + type.displayName()));
        for (String difference : differences) {
            rows.add(Evidence.of(difference, "response change"));
        }

        StringBuilder detail = new StringBuilder();
        detail.append("The application responds differently when the ").append(type.displayName())
                .append(" '").append(name).append("' is present, so it is reading it even though ")
                .append("nothing in the page references it.\n\n")
                .append("This was confirmed by re-sending the request, and by checking that an ")
                .append("invented name of the same shape does *not* produce the same change - ")
                .append("so the application is reacting to this specific name rather than to ")
                .append("unknown input in general.\n\nResponse features that changed:\n");
        for (String difference : differences) {
            detail.append("  ").append(difference).append('\n');
        }
        if (wafProne) {
            detail.append("\nNote: this name is on the list of terms that commonly trigger web "
                    + "application firewalls. The difference may be the WAF reacting rather than "
                    + "the application.\n");
        }

        sink.accept(com.ffffff.miner.core.FindingDraft
                .of(FindingType.SECRET_INPUT, new LiveEvidenceRef(
                        evidence != null ? evidence : target.message()))
                .title("Hidden " + type.displayName() + ": " + name)
                .discriminator(type.name() + " " + name)
                .severity(Severity.INFORMATION)
                .confidence(wafProne ? Confidence.TENTATIVE : Confidence.FIRM)
                .detail(detail.toString())
                .attribute("name", name)
                .attribute("location", type.displayName())
                .evidence(rows)
                .build());
    }

    private void reportAbort(ScanTarget target, String reason) {
        log.warn(type + " mining aborted on " + target.url() + ": " + reason);
        sink.accept(com.ffffff.miner.core.FindingDraft
                .of(FindingType.SCAN_ERROR, new LiveEvidenceRef(target.message()))
                .title("Parameter mining could not run")
                .discriminator("param.abort." + type.name())
                .detail("Mining " + type.displayName() + "s on this target was abandoned: "
                        + reason + ".\n\nThis is reported rather than returning silently, "
                        + "because 'found nothing' and 'could not measure anything' mean very "
                        + "different things.")
                .evidence(Evidence.of(reason))
                .build());
    }
}
