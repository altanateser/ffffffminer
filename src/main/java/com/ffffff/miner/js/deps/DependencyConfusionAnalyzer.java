package com.ffffff.miner.js.deps;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * Reports dependencies whose names are unclaimed on their public registry.
 *
 * <p>If an application depends on a package that nobody has published, an attacker can
 * publish it and - depending on the resolution order of the build - have their code run
 * inside the victim's pipeline.
 *
 * <p>Extends upstream from npm alone to six ecosystems. Every lookup goes through Burp's
 * HTTP stack, so it honours upstream proxy configuration and appears in Burp's history
 * where it can be audited.
 */
public final class DependencyConfusionAnalyzer implements Analyzer {

    private final DependencyExtractor extractor;
    private final RegistryClient registry;
    private final JsSettings settings;

    public DependencyConfusionAnalyzer(RegexEngine engine, RegistryClient registry, JsSettings settings) {
        this.extractor = new DependencyExtractor(engine);
        this.registry = registry;
        this.settings = settings;
    }

    @Override
    public String id() {
        return "js.dependencies";
    }

    @Override
    public String displayName() {
        return "Dependency confusion";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return new ContentClassifier.Kind[]{
                ContentClassifier.Kind.JAVASCRIPT,
                ContentClassifier.Kind.JSON,
                ContentClassifier.Kind.CSS,
                ContentClassifier.Kind.SOURCE_MAP,
                ContentClassifier.Kind.OTHER};
    }

    @Override
    public boolean sendsRequests() {
        return true;
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty()) {
            return;
        }
        List<DependencyExtractor.Reference> references =
                extractor.extract(context.body(), context.url());
        if (references.isEmpty()) {
            return;
        }
        context.cancellation().check();

        int timeout = context.settings().integer(settings.registryTimeoutMs);
        boolean verify = context.settings().bool(settings.verifyDependencies);
        MinerHttpClient.Budget budget =
                new MinerHttpClient.Budget(context.settings().integer(settings.maxRegistryLookups));

        // Always report what was found, even without verification: the inventory alone is
        // useful, and it makes clear the analyser ran.
        reportInventory(context, references);

        if (!verify) {
            return;
        }

        List<Evidence> unclaimed = new ArrayList<>();
        List<Evidence> missingScopes = new ArrayList<>();
        List<Evidence> nonRegistry = new ArrayList<>();
        Set<String> checkedScopes = new LinkedHashSet<>();

        for (DependencyExtractor.Reference reference : references) {
            context.cancellation().check();

            if (DependencyExtractor.isNonRegistryVersion(reference.version())) {
                // Pinned to git, a file or a workspace: not confusable.
                nonRegistry.add(new Evidence(reference.name(),
                        reference.ecosystem().displayName() + ", pinned to "
                                + reference.version(), List.of(), List.of()));
                continue;
            }

            Ecosystem ecosystem = reference.ecosystem();
            try {
                if (!registry.isReachable(ecosystem, timeout, budget, context.cancellation())) {
                    continue;
                }

                Optional<String> scope = RegistryClient.scopeOf(reference.name());
                if (scope.isPresent()) {
                    if (!checkedScopes.add(scope.get())) {
                        continue;
                    }
                    Ecosystem.Verdict orgVerdict = registry.lookupNpmOrganisation(
                            scope.get(), timeout, budget, context.cancellation());
                    if (orgVerdict == Ecosystem.Verdict.UNCLAIMED) {
                        missingScopes.add(new Evidence("@" + scope.get(),
                                "organisation is unregistered on npm", List.of(), List.of()));
                    }
                    continue;
                }

                if (registry.lookup(ecosystem, reference.name(), timeout, budget,
                        context.cancellation()) == Ecosystem.Verdict.UNCLAIMED) {
                    unclaimed.add(new Evidence(reference.name(),
                            ecosystem.displayName() + ", referenced from " + reference.source(),
                            reference.range().length() > 0 ? List.of(reference.range()) : List.of(),
                            List.of()));
                }
            } catch (MinerHttpClient.BudgetExhaustedException e) {
                context.log().warn(id() + ": registry lookup budget exhausted on " + context.url()
                        + "; remaining dependencies were not checked");
                break;
            }
        }

        if (!unclaimed.isEmpty()) {
            context.report(context.draft(FindingType.DEPENDENCY_CONFUSION)
                    .discriminator("unclaimed")
                    .severity(Severity.HIGH)
                    .confidence(Confidence.CERTAIN)
                    .detail("These packages are referenced by the application but are not "
                            + "registered on their public registry.\n\nAnyone can publish "
                            + "them. If the build resolves against the public registry - "
                            + "directly, or by falling back when an internal registry misses - "
                            + "an attacker's code runs in the build.")
                    .evidence(unclaimed)
                    .build());
        }
        if (!missingScopes.isEmpty()) {
            context.report(context.draft(FindingType.DEPENDENCY_ORG_MISSING)
                    .discriminator("missing-scope")
                    .severity(Severity.HIGH)
                    .confidence(Confidence.CERTAIN)
                    .detail("These npm organisations do not exist.\n\nThis is worse than a "
                            + "single unclaimed package: registering the organisation lets an "
                            + "attacker publish anything under the whole scope.")
                    .evidence(missingScopes)
                    .build());
        }
        if (!nonRegistry.isEmpty()) {
            context.report(context.draft(FindingType.DEPENDENCY_NON_NPM)
                    .discriminator("non-registry")
                    .detail("These dependencies resolve somewhere other than the public "
                            + "registry - a git URL, a local path or a workspace link. Not "
                            + "confusable, but they disclose internal infrastructure and "
                            + "development practices.")
                    .evidence(nonRegistry)
                    .build());
        }
    }

    private void reportInventory(AnalysisContext context, List<DependencyExtractor.Reference> references) {
        Map<Ecosystem, Integer> counts = new EnumMap<>(Ecosystem.class);
        List<Evidence> evidence = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (DependencyExtractor.Reference reference : references) {
            counts.merge(reference.ecosystem(), 1, Integer::sum);
            String label = reference.nameOnly()
                    ? reference.name()
                    : reference.name() + "@" + reference.version();
            if (seen.add(label)) {
                evidence.add(new Evidence(label,
                        reference.ecosystem().displayName() + ", " + reference.source(),
                        reference.range().length() > 0 ? List.of(reference.range()) : List.of(),
                        List.of()));
            }
        }
        if (evidence.isEmpty()) {
            return;
        }

        StringBuilder detail = new StringBuilder("Dependencies disclosed by ")
                .append(context.url()).append(":\n");
        counts.forEach((ecosystem, count) ->
                detail.append("  ").append(ecosystem.displayName()).append(": ")
                        .append(count).append('\n'));

        context.report(context.draft(FindingType.DEPENDENCIES)
                .discriminator("inventory")
                .detail(detail.toString())
                .attribute("count", Integer.toString(evidence.size()))
                .evidence(evidence)
                .build());
    }
}
