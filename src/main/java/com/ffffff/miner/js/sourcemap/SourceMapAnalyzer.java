package com.ffffff.miner.js.sourcemap;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.MinerPaths;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Recovers original source from JavaScript source maps.
 *
 * <p>Handles both forms: a map inlined into the bundle as a base64 {@code data:} comment,
 * and a map published as a separate file. For the separate case, candidate locations come
 * from {@link SourceMapCandidates} rather than from appending {@code .map} and hoping.
 *
 * <p>The remote form sends requests, so it is excluded from the passive path and only
 * runs when explicitly launched.
 */
public final class SourceMapAnalyzer implements Analyzer {

    private static final DateTimeFormatter STAMP =
            DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss");

    private final PatternSet inlinePattern;
    private final SourceMapWriter writer;
    private final MinerHttpClient http;
    private final JsSettings settings;
    private final Optional<MinerPaths> paths;
    private final boolean fetchRemote;

    /**
     * @param fetchRemote when false, only inline maps are handled and no requests are sent,
     *                    which is what makes an instance usable on the passive path
     */
    public SourceMapAnalyzer(RegexEngine engine, SourceMapWriter writer, MinerHttpClient http,
                             JsSettings settings, Optional<MinerPaths> paths, boolean fetchRemote) {
        this.writer = writer;
        this.http = http;
        this.settings = settings;
        this.paths = paths;
        this.fetchRemote = fetchRemote;
        this.inlinePattern = PatternSet.builder(engine)
                .maxMatchesPerPattern(20)
                .add("inline",
                        "sourceMappingURL=data:application/json[^,]{0,60},([A-Za-z0-9+/=]{40,})",
                        RegexEngine.CASE_INSENSITIVE, 1, "sourcemappingurl=data:")
                .build();
    }

    @Override
    public String id() {
        return fetchRemote ? "js.sourcemap-remote" : "js.sourcemap-inline";
    }

    @Override
    public String displayName() {
        return fetchRemote ? "Source maps (fetch remote)" : "Inline source maps";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return fetchRemote
                ? new ContentClassifier.Kind[]{
                        ContentClassifier.Kind.JAVASCRIPT, ContentClassifier.Kind.SOURCE_MAP}
                : new ContentClassifier.Kind[]{
                        ContentClassifier.Kind.JAVASCRIPT, ContentClassifier.Kind.CSS,
                        ContentClassifier.Kind.SOURCE_MAP};
    }

    @Override
    public boolean sendsRequests() {
        return fetchRemote;
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty() || paths.isEmpty()) {
            return;
        }

        // The response may itself be a map, e.g. when one is in the site map already.
        if (context.kind() == ContentClassifier.Kind.SOURCE_MAP
                || SourceMapDocument.looksLikeSourceMap(context.body().prefix(4096))) {
            SourceMapDocument.parse(context.body().text()).ifPresent(document ->
                    reconstruct(context, document, context.body().text(), context.url(), "served directly"));
            return;
        }

        if (handleInline(context)) {
            return;
        }
        if (fetchRemote) {
            fetchRemote(context);
        }
    }

    /** @return true if an inline map was found and handled */
    private boolean handleInline(AnalysisContext context) {
        PatternSet.Result result = inlinePattern.scan(context.body());
        if (result.matches().isEmpty()) {
            return false;
        }
        boolean handled = false;

        for (PatternSet.PatternMatch match : result.matches()) {
            context.cancellation().check();
            String decoded;
            try {
                decoded = new String(Base64.getDecoder().decode(match.value().trim()),
                        StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                continue;
            }
            Optional<SourceMapDocument> document = SourceMapDocument.parse(decoded);
            if (document.isPresent()) {
                reconstruct(context, document.get(), decoded, context.url(), "inlined in the bundle");
                handled = true;
            }
        }
        return handled;
    }

    private void fetchRemote(AnalysisContext context) {
        int limit = context.settings().integer(settings.maxSourceMapCandidates);
        List<SourceMapCandidates.Candidate> candidates = SourceMapCandidates.forScript(
                context.url(), context.body(), null, limit);
        if (candidates.isEmpty()) {
            return;
        }

        int timeout = context.settings().integer(settings.registryTimeoutMs);
        MinerHttpClient.Budget budget = new MinerHttpClient.Budget(limit + 2);

        for (SourceMapCandidates.Candidate candidate : candidates) {
            context.cancellation().check();
            Optional<HttpRequestResponse> response;
            try {
                response = http.get(candidate.url(), timeout, budget, context.cancellation());
            } catch (MinerHttpClient.BudgetExhaustedException e) {
                return;
            }
            if (response.isEmpty() || MinerHttpClient.statusOf(response.get()) != 200) {
                continue;
            }

            String text = MinerHttpClient.bodyOf(response.get());
            Optional<SourceMapDocument> document = SourceMapDocument.parse(text);
            if (document.isEmpty() || document.get().version() != 3) {
                continue;
            }
            // First hit wins: candidates are ordered by likelihood, so the common case
            // costs one request.
            reconstruct(context, document.get(), text, candidate.url(),
                    "found via " + candidate.origin().name().toLowerCase(Locale.ROOT).replace('_', ' '));
            return;
        }
    }

    private void reconstruct(AnalysisContext context, SourceMapDocument document,
                             String rawMap, String mapUrl, String how) {
        MinerPaths minerPaths = paths.orElseThrow();
        Path root = minerPaths.dumps()
                .resolve("sourcemaps")
                .resolve(safeHost(context.url()))
                .resolve(LocalDateTime.now().format(STAMP));

        SourceMapWriter.Summary summary = document.recoverableCount() > 0
                ? writer.write(document, root, rawMap, SourceMapWriter.Budget.defaults())
                : null;

        List<Evidence> evidence = new ArrayList<>();
        int shown = Math.min(document.sources().size(), 200);
        for (int i = 0; i < shown; i++) {
            evidence.add(Evidence.of(document.sources().get(i),
                    (i < document.contents().size() && document.contents().get(i) != null)
                            ? "recovered" : "path only"));
        }

        StringBuilder detail = new StringBuilder();
        detail.append("A source map for this file was ").append(how).append(".\n\n")
                .append(document.sources().size()).append(" original source path(s) disclosed");
        if (document.sectionCount() > 0) {
            detail.append(", across ").append(document.sectionCount()).append(" index-map section(s)");
        }
        detail.append(".\n");

        if (summary != null) {
            detail.append('\n').append(summary.describe()).append(".\n")
                    .append("Written to: ").append(root).append('\n');
            if (summary.refused() > 0) {
                detail.append("\n").append(summary.refused())
                        .append(" path(s) were refused as unsafe - a source map's paths come "
                                + "from whoever built the bundle, and these tried to escape the "
                                + "output directory:\n");
                for (String refused : summary.refusedPaths()) {
                    detail.append("  ").append(refused).append('\n');
                }
            }
        } else {
            detail.append("\nThis map has no embedded source text, so nothing could be written. "
                    + "The paths above still disclose the internal directory structure and every "
                    + "dependency - which is why it is reported rather than discarded.\n");
        }

        context.report(context.draft(FindingType.SOURCE_MAP)
                .discriminator("sourcemap " + mapUrl)
                .severity(document.recoverableCount() > 0 ? Severity.MEDIUM : Severity.LOW)
                .detail(detail.toString())
                .attribute("mapUrl", mapUrl)
                .attribute("sources", Integer.toString(document.sources().size()))
                .attribute("recovered", Integer.toString(document.recoverableCount()))
                .attribute("outputDirectory", summary == null ? "" : root.toString())
                .evidence(evidence)
                .build());
    }

    private static String safeHost(String url) {
        try {
            String host = URI.create(url).getHost();
            return (host == null || host.isBlank())
                    ? "unknown-host"
                    : host.replaceAll("[^A-Za-z0-9._-]", "_");
        } catch (RuntimeException e) {
            return "unknown-host";
        }
    }
}
