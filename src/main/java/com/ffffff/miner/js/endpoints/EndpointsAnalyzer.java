package com.ffffff.miner.js.endpoints;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Discovers API endpoints in scripts, configuration and API descriptions.
 *
 * <p>Reports one consolidated finding rather than upstream's five (one per HTTP verb),
 * with the method and how it was found recorded per row. Everything found is also handed
 * to the {@link DiscoveredEndpointSink} so the parameter engine can pick it up.
 */
public final class EndpointsAnalyzer implements Analyzer {

    private final EndpointExtractor aggressive;
    private final EndpointExtractor conservative;
    private final JsSettings settings;
    private final DiscoveredEndpointSink discovered;

    public EndpointsAnalyzer(RegexEngine engine, JsSettings settings, DiscoveredEndpointSink discovered) {
        // Both variants are compiled up front so the setting can be flipped mid-session
        // without rebuilding an automaton.
        this.aggressive = new EndpointExtractor(engine, true);
        this.conservative = new EndpointExtractor(engine, false);
        this.settings = settings;
        this.discovered = discovered;
    }

    @Override
    public String id() {
        return "js.endpoints";
    }

    @Override
    public String displayName() {
        return "API endpoints";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return new ContentClassifier.Kind[]{
                ContentClassifier.Kind.JAVASCRIPT,
                ContentClassifier.Kind.JSON,
                ContentClassifier.Kind.HTML};
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty()) {
            return;
        }
        boolean useAggressive = context.settings().bool(settings.endpointsAggressive);
        boolean includeAssets = context.settings().bool(settings.endpointsIncludeAssets);
        int max = context.settings().integer(settings.maxEndpoints);

        List<EndpointExtractor.Endpoint> found = new ArrayList<>();

        // A served API description is authoritative: parse it rather than pattern-match it.
        if (context.kind() == ContentClassifier.Kind.JSON
                && OpenApiExtractor.looksLikeOpenApi(context.body())) {
            found.addAll(OpenApiExtractor.extract(context.body(), max));
        }

        if (found.size() < max) {
            EndpointExtractor extractor = useAggressive ? aggressive : conservative;
            found.addAll(extractor.extract(context.body(), includeAssets, max - found.size()));
        }
        context.cancellation().check();

        if (found.isEmpty()) {
            return;
        }

        // Deduplicate across origins: the same path found by fetch() and by a literal is
        // one endpoint.
        Map<String, EndpointExtractor.Endpoint> unique = new LinkedHashMap<>();
        for (EndpointExtractor.Endpoint endpoint : found) {
            unique.putIfAbsent(endpoint.method() + " " + endpoint.value(), endpoint);
        }

        List<Evidence> evidence = new ArrayList<>(unique.size());
        for (EndpointExtractor.Endpoint endpoint : unique.values()) {
            String detail = endpoint.method().isEmpty()
                    ? endpoint.origin().name().toLowerCase(java.util.Locale.ROOT)
                    : endpoint.method() + " via "
                    + endpoint.origin().name().toLowerCase(java.util.Locale.ROOT);
            evidence.add(new Evidence(endpoint.value(), detail,
                    endpoint.range().length() > 0 ? List.of(endpoint.range()) : List.of(),
                    List.of()));
        }

        context.report(context.draft(FindingType.API_ENDPOINTS)
                .detail(unique.size() + " endpoint(s) referenced by " + context.url()
                        + ".\n\nExtracted from call sites, router tables and API descriptions. "
                        + "Endpoints found here are handed to the parameter engine "
                        + "automatically when auto-mining is enabled.")
                .attribute("count", Integer.toString(unique.size()))
                .attribute("mode", useAggressive ? "aggressive" : "conservative")
                .evidence(evidence)
                .build());

        // Hand off for parameter mining. Done last so a failure here cannot lose the
        // finding that was already reported.
        context.targetIfLive().ifPresent(target -> {
            try {
                discovered.discovered(target, new ArrayList<>(unique.values()));
            } catch (RuntimeException e) {
                context.log().warn("endpoint hand-off failed", e);
            }
        });
    }
}
