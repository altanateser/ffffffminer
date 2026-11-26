package com.ffffff.miner.js.secrets;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MarkerRange;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Finds hardcoded credentials in static files.
 *
 * <p>Reports one finding per rule per URL rather than one per match, so a bundle with
 * forty keyword hits is one row rather than forty, while a GitHub token and an AWS key
 * stay separate - they have different severities and different remediation.
 */
public final class SecretsAnalyzer implements Analyzer {

    private final PatternSet patterns;
    private final Map<String, SecretPattern> catalog;
    private final JsSettings settings;

    public SecretsAnalyzer(RegexEngine engine, JsSettings settings) {
        // The full catalogue is compiled once. The heuristic tier is filtered at report
        // time rather than at compile time, so toggling the setting takes effect without
        // rebuilding the automaton.
        this.patterns = SecretCatalog.compile(engine, true);
        this.catalog = SecretCatalog.byId();
        this.settings = settings;
    }

    @Override
    public String id() {
        return "js.secrets";
    }

    @Override
    public String displayName() {
        return "Secrets and credentials";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return new ContentClassifier.Kind[]{
                ContentClassifier.Kind.JAVASCRIPT,
                ContentClassifier.Kind.JSON,
                ContentClassifier.Kind.HTML,
                ContentClassifier.Kind.SOURCE_MAP};
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty()) {
            return;
        }
        boolean includeHeuristics = context.settings().bool(settings.heuristicSecrets);
        double threshold = context.settings().decimal(settings.entropyThreshold);
        int minLength = context.settings().integer(settings.minSecretLength);
        boolean adaptive = context.settings().bool(settings.adaptiveEntropy);

        PatternSet.Result result = patterns.scan(context.body());
        context.cancellation().check();

        if (result.matches().isEmpty()) {
            context.log().trace(id() + " " + context.url() + ": " + result.stats().summary());
            return;
        }

        // Group by rule so each provider gets its own finding.
        Map<String, List<Hit>> byPattern = new LinkedHashMap<>();
        for (PatternSet.PatternMatch match : result.matches()) {
            SecretPattern rule = catalog.get(match.patternId());
            if (rule == null) {
                continue;
            }
            if (!rule.isStructural() && !includeHeuristics) {
                continue;
            }
            String value = match.value();

            boolean highEntropy = true;
            if (!rule.isStructural()) {
                // Only the heuristic tier is filtered. Applying these to a structural
                // match would discard real tokens that happen to look unrandom.
                if (!FalsePositiveFilter.isPlausible(value, minLength)) {
                    continue;
                }
                highEntropy = ShannonEntropy.isHighEntropy(value, threshold, adaptive);
            }
            byPattern.computeIfAbsent(match.patternId(), k -> new ArrayList<>())
                    .add(new Hit(value, match.range(), highEntropy));
        }

        for (Map.Entry<String, List<Hit>> entry : byPattern.entrySet()) {
            context.cancellation().check();
            reportRule(context, catalog.get(entry.getKey()), entry.getValue());
        }

        context.log().debug(id() + " " + context.url() + ": "
                + byPattern.size() + " rule(s) matched; " + result.stats().summary());
    }

    private void reportRule(AnalysisContext context, SecretPattern rule, List<Hit> hits) {
        Set<String> seen = new LinkedHashSet<>();
        List<Evidence> evidence = new ArrayList<>();
        boolean anyHighEntropy = false;

        for (Hit hit : hits) {
            if (!seen.add(hit.value())) {
                continue;
            }
            anyHighEntropy |= hit.highEntropy();
            String detail = rule.isStructural()
                    ? rule.displayName()
                    : String.format("entropy %.2f", ShannonEntropy.of(hit.value()));
            evidence.add(new Evidence(hit.value(), detail, List.of(hit.range()), List.of()));
        }
        if (evidence.isEmpty()) {
            return;
        }

        // Structural matches are Certain: the provider's own prefix identifies them.
        // Keyword matches are Firm only when the value also looks random.
        Confidence confidence = rule.isStructural()
                ? Confidence.CERTAIN
                : (anyHighEntropy ? Confidence.FIRM : Confidence.TENTATIVE);

        StringBuilder detail = new StringBuilder();
        detail.append(rule.displayName()).append(" found in ").append(context.url()).append(".\n\n");
        if (rule.isStructural()) {
            detail.append("This matches the credential format used by the provider, so it is "
                    + "very unlikely to be a coincidence. Treat it as live until proven "
                    + "otherwise and rotate it.\n");
        } else {
            detail.append("Matched by keyword proximity rather than by a known credential "
                    + "format, so verify before acting. Confidence reflects how random the "
                    + "value looks.\n");
        }
        if (rule.canValidate()) {
            detail.append("\nThis credential type can be verified against ")
                    .append(rule.validator())
                    .append(". Verification is off by default because it transmits the "
                            + "credential to a third party.\n");
        }

        context.report(context.draft(FindingType.SECRETS)
                .title(rule.displayName())
                .discriminator(rule.id())
                .severity(rule.severity())
                .confidence(confidence)
                .detail(detail.toString())
                .attribute("rule", rule.id())
                .attribute("tier", rule.tier().name().toLowerCase(java.util.Locale.ROOT))
                .evidence(evidence)
                .build());
    }

    private record Hit(String value, MarkerRange range, boolean highEntropy) {
    }
}
