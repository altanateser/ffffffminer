package com.ffffff.miner.js.framework;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MarkerRange;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.core.Urls;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;
import com.ffffff.miner.js.endpoints.DiscoveredEndpointSink;
import com.ffffff.miner.js.endpoints.EndpointExtractor;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Reads build artifacts that modern JavaScript frameworks ship to the browser.
 *
 * <p>Three things upstream js-miner has no concept of, because it predates all of them
 * being common:
 *
 * <ul>
 *   <li><b>Next.js route manifests.</b> {@code _buildManifest.js},
 *       {@code app-build-manifest.json} and {@code routes-manifest.json} enumerate every
 *       route the application has - including ones no link points at and no crawl will
 *       ever reach. On a Next.js target this is usually the single highest-value file
 *       served.
 *   <li><b>RSC payloads.</b> React Server Components stream state into the page as
 *       {@code self.__next_f.push([...])}, which routinely contains internal API shapes
 *       and occasionally server-side data.
 *   <li><b>Build-time environment variables.</b> {@code NEXT_PUBLIC_*}, {@code VITE_*}
 *       and {@code REACT_APP_*} are inlined into the bundle at build time. Developers
 *       frequently put real secrets in them believing they stay server-side.
 * </ul>
 */
public final class FrameworkArtifactsAnalyzer implements Analyzer {

    private static final int CI = RegexEngine.CASE_INSENSITIVE;

    /** Filenames that are route manifests rather than ordinary bundles. */
    private static final String[] MANIFEST_NAMES = {
            "_buildmanifest.js", "_ssgmanifest.js", "app-build-manifest.json",
            "build-manifest.json", "routes-manifest.json", "app-path-routes-manifest.json",
            "prerender-manifest.json", "middleware-manifest.json"};

    private final PatternSet patterns;
    private final JsSettings settings;
    private final DiscoveredEndpointSink discovered;

    public FrameworkArtifactsAnalyzer(RegexEngine engine, JsSettings settings,
                                      DiscoveredEndpointSink discovered) {
        this.settings = settings;
        this.discovered = discovered;
        this.patterns = PatternSet.builder(engine)
                .maxMatchesPerPattern(500)
                // Inlined build-time environment variables, with their values.
                .add("env.next", "(NEXT_PUBLIC_[A-Z0-9_]{2,60})\\s*[:=]\\s*[\"'`]([^\"'`]{1,200})[\"'`]",
                        0, 0, "NEXT_PUBLIC_")
                .add("env.vite", "(VITE_[A-Z0-9_]{2,60})\\s*[:=]\\s*[\"'`]([^\"'`]{1,200})[\"'`]",
                        0, 0, "VITE_")
                .add("env.cra", "(REACT_APP_[A-Z0-9_]{2,60})\\s*[:=]\\s*[\"'`]([^\"'`]{1,200})[\"'`]",
                        0, 0, "REACT_APP_")
                .add("env.nuxt", "(NUXT_PUBLIC_[A-Z0-9_]{2,60})\\s*[:=]\\s*[\"'`]([^\"'`]{1,200})[\"'`]",
                        0, 0, "NUXT_PUBLIC_")
                // Route strings inside a Next.js manifest.
                .add("manifest.route", "[\"'](/[A-Za-z0-9_\\-./\\[\\]{}$]{0,200})[\"']\\s*:",
                        0, 1, "\":", "':")
                // Source map declarations, including the Sentry debug id.
                .add("sourcemap.declared", "sourceMappingURL=([^\\s*\"'`]{1,300})", 0, 1,
                        "sourcemappingurl=")
                .add("sourcemap.debugid", "debugId[\"'\\s:=]{1,6}[\"']?"
                        + "([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                        CI, 1, "debugid")
                // Module federation exposes another application's bundle.
                .add("federation.remote", "([A-Za-z0-9_\\-./:]{0,200}remoteEntry\\.js)", 0, 1,
                        "remoteentry.js")
                .build();
    }

    @Override
    public String id() {
        return "js.framework";
    }

    @Override
    public String displayName() {
        return "Framework build artifacts";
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
        PatternSet.Result result = patterns.scan(context.body());
        context.cancellation().check();

        reportEnvironment(context, result);
        reportSourceMapHints(context, result);
        reportFederation(context, result);

        if (isManifest(context.url())) {
            reportManifestRoutes(context, result);
        }
        reportRscPayload(context);
    }

    private static boolean isManifest(String url) {
        String path = Urls.path(url).toLowerCase(Locale.ROOT);
        int slash = path.lastIndexOf('/');
        String name = (slash < 0) ? path : path.substring(slash + 1);
        for (String manifest : MANIFEST_NAMES) {
            if (name.equals(manifest)) {
                return true;
            }
        }
        return false;
    }

    private void reportEnvironment(AnalysisContext context, PatternSet.Result result) {
        List<Evidence> evidence = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (PatternSet.PatternMatch match : result.matches()) {
            if (!match.patternId().startsWith("env.")) {
                continue;
            }
            String value = match.value();
            if (seen.add(value)) {
                evidence.add(new Evidence(value, "inlined at build time",
                        List.of(match.range()), List.of()));
            }
        }
        if (evidence.isEmpty()) {
            return;
        }
        context.report(context.draft(FindingType.SECRETS)
                .title("Build-time environment variables")
                .discriminator("framework.env")
                .severity(Severity.LOW)
                .confidence(com.ffffff.miner.core.Confidence.CERTAIN)
                .detail("Framework environment variables were inlined into this bundle at "
                        + "build time and are readable by anyone who loads the page.\n\n"
                        + "These prefixes are intended for non-sensitive configuration, but "
                        + "they are a routine place to find real credentials: the naming "
                        + "suggests 'public' to the framework while reading as 'environment "
                        + "variable, therefore secret' to whoever set it. Check each value.")
                .attribute("count", Integer.toString(evidence.size()))
                .evidence(evidence)
                .build());
    }

    private void reportSourceMapHints(AnalysisContext context, PatternSet.Result result) {
        List<Evidence> evidence = new ArrayList<>();
        for (PatternSet.PatternMatch match : result.matches()) {
            if (match.patternId().equals("sourcemap.declared")) {
                String value = match.value();
                String kind = value.startsWith("data:")
                        ? "inline base64 source map"
                        : "declared source map URL";
                evidence.add(new Evidence(
                        value.length() > 200 ? value.substring(0, 200) + "…" : value,
                        kind, List.of(match.range()), List.of()));
            } else if (match.patternId().equals("sourcemap.debugid")) {
                evidence.add(new Evidence(match.value(), "Sentry debug id",
                        List.of(match.range()), List.of()));
            }
        }
        if (evidence.isEmpty()) {
            return;
        }
        context.report(context.draft(FindingType.SOURCE_MAP)
                .title("Source map reference")
                .discriminator("framework.sourcemap-hint")
                .detail("This file declares where its source map lives. The declaration is "
                        + "the highest-value lead for reconstructing the original source, and "
                        + "is what a scanner that only tries appending '.map' misses.")
                .evidence(evidence)
                .build());
    }

    private void reportFederation(AnalysisContext context, PatternSet.Result result) {
        List<Evidence> evidence = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();
        for (PatternSet.PatternMatch match : result.matches()) {
            if (match.patternId().equals("federation.remote") && seen.add(match.value())) {
                evidence.add(new Evidence(match.value(), "module federation remote",
                        List.of(match.range()), List.of()));
            }
        }
        if (evidence.isEmpty()) {
            return;
        }
        context.report(context.draft(FindingType.API_ENDPOINTS)
                .title("Module federation remote")
                .discriminator("framework.federation")
                .detail("This application loads code from another application's bundle at "
                        + "runtime. The remote is a separate deployment worth analysing in "
                        + "its own right, and often belongs to a different team or scope.")
                .evidence(evidence)
                .build());
    }

    private void reportManifestRoutes(AnalysisContext context, PatternSet.Result result) {
        int max = context.settings().integer(settings.maxEndpoints);
        List<Evidence> evidence = new ArrayList<>();
        List<EndpointExtractor.Endpoint> routes = new ArrayList<>();
        Set<String> seen = new LinkedHashSet<>();

        for (PatternSet.PatternMatch match : result.matches()) {
            if (!match.patternId().equals("manifest.route") || evidence.size() >= max) {
                continue;
            }
            String route = match.value();
            // Manifests also key on chunk filenames; those are not routes.
            if (route.endsWith(".js") || route.endsWith(".css") || route.endsWith(".map")) {
                continue;
            }
            if (!seen.add(route)) {
                continue;
            }
            evidence.add(new Evidence(route, "route", List.of(match.range()), List.of()));
            routes.add(new EndpointExtractor.Endpoint(
                    route, EndpointExtractor.Origin.ROUTER, "", match.range()));
        }
        if (evidence.isEmpty()) {
            return;
        }

        context.report(context.draft(FindingType.API_ENDPOINTS)
                .title("Application route manifest")
                .discriminator("framework.manifest")
                .severity(Severity.LOW)
                .detail(evidence.size() + " route(s) enumerated from a framework build "
                        + "manifest.\n\nA manifest lists every route the application was "
                        + "built with, including ones nothing links to and no crawl would "
                        + "reach. Bracketed segments such as [id] are dynamic parameters.")
                .attribute("count", Integer.toString(evidence.size()))
                .evidence(evidence)
                .build());

        context.targetIfLive().ifPresent(target -> {
            try {
                discovered.discovered(target, routes);
            } catch (RuntimeException e) {
                context.log().warn("route hand-off failed", e);
            }
        });
    }

    /**
     * React Server Components stream page state into inline scripts. The payload is a
     * flat string, so this reports its presence and size rather than trying to parse a
     * format that changes between Next.js releases.
     */
    private void reportRscPayload(AnalysisContext context) {
        ScanBody body = context.body();
        String text = body.text();
        int index = text.indexOf("self.__next_f.push");
        if (index < 0) {
            return;
        }
        int occurrences = 0;
        int from = index;
        while (from >= 0 && occurrences < 10_000) {
            occurrences++;
            from = text.indexOf("self.__next_f.push", from + 1);
        }

        int end = Math.min(text.length(), index + 300);
        context.report(context.draft(FindingType.API_ENDPOINTS)
                .title("React Server Components payload")
                .discriminator("framework.rsc")
                .severity(Severity.INFORMATION)
                .detail("This response streams RSC payload chunks into the page. They carry "
                        + "the data the server rendered with, which often includes internal "
                        + "API shapes, identifiers and occasionally fields the UI never "
                        + "displays. Worth reading manually - the format changes between "
                        + "framework releases, so it is reported rather than parsed.")
                .attribute("chunks", Integer.toString(occurrences))
                .evidence(new Evidence(text.substring(index, end),
                        occurrences + " chunk(s)", List.of(new MarkerRange(index, end)), List.of()))
                .build());
    }
}
