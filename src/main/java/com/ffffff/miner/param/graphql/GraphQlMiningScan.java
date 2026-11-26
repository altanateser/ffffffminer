package com.ffffff.miner.param.graphql;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.ParamSettings;
import com.ffffff.miner.param.engine.BucketSearch;
import com.ffffff.miner.param.wordlist.Wordlists;
import com.ffffff.miner.store.LiveEvidenceRef;
import com.ffffff.miner.task.Cancellation;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Enumerates a GraphQL schema when introspection is disabled.
 *
 * <p>Disabling introspection is widely treated as sufficient protection for a schema. It
 * is not: the server still has to tell you whether a field exists in order to reject an
 * invalid query, and that is enough to enumerate it. This applies the same bucketed binary
 * search the parameter engine uses, so the cost is logarithmic rather than one request per
 * candidate name.
 *
 * <p>Absent from param-miner entirely, and a significant gap for a tool written in 2026.
 */
public final class GraphQlMiningScan {

    private final MinerHttpClient http;
    private final Wordlists wordlists;
    private final ParamSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public GraphQlMiningScan(MinerHttpClient http, Wordlists wordlists, ParamSettings settings,
                             FindingSink sink, MinerLog.Tagged log) {
        this.http = http;
        this.wordlists = wordlists;
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder("param.graphql", "GraphQL schema mining")
                .group(FindingType.Group.PARAM_MINING)
                .order(36)
                .requires(ScanDescriptor.Requirement.REQUEST)
                .settingsPrefix("fm.param.")
                .description("Enumerates fields and arguments on a GraphQL endpoint whose "
                        + "introspection is disabled, using the same binary search as parameter "
                        + "mining.")
                .launcher(this::run)
                .build();
    }

    private void run(ScanRequest request) {
        for (ScanTarget target : request.targets()) {
            request.handle().cancellation().check();
            mineOne(target, request);
            request.handle().advance();
        }
    }

    private void mineOne(ScanTarget target, ScanRequest request) {
        HttpRequest base = target.message().request();
        Cancellation cancellation = request.handle().cancellation();
        MinerHttpClient.Budget budget = new MinerHttpClient.Budget(
                request.settings().integer(settings.maxRequestsPerScan));
        int timeout = 15_000;

        // Confirm this is actually GraphQL before sending a few hundred queries at it.
        Optional<HttpRequestResponse> probe = http.send(
                base.withBody(GraphQlQueries.probeQuery())
                        .withUpdatedHeader("Content-Type", "application/json")
                        .withMethod("POST"),
                target.host(), timeout, budget, cancellation);

        if (probe.isEmpty() || !GraphQlQueries.looksLikeGraphQl(MinerHttpClient.bodyOf(probe.get()))) {
            log.debug(target.url() + " does not answer GraphQL; skipping");
            return;
        }
        log.info("GraphQL endpoint confirmed at " + target.url());

        // Free schema disclosure: many servers suggest real field names in their errors.
        Set<String> suggested = new LinkedHashSet<>(
                GraphQlQueries.suggestedNames(MinerHttpClient.bodyOf(probe.get())));

        List<String> candidates = GraphQlQueries.candidatesFrom(
                wordlists.load(Wordlists.Bundled.PARAMS),
                request.settings().integer(settings.maxNameLength) * 200);
        if (!suggested.isEmpty()) {
            List<String> combined = new ArrayList<>(suggested);
            combined.addAll(candidates);
            candidates = combined;
        }

        request.handle().setTotal(candidates.size());
        request.handle().setMessage("mining " + candidates.size() + " GraphQL field names");

        GraphQlProbeSender sender = new GraphQlProbeSender(http, base, target.host(),
                GraphQlProbeSender.Mode.FIELD, "", timeout, budget, cancellation);

        List<String> found = new ArrayList<>();
        BucketSearch.Result result = new BucketSearch(log).run(sender,
                new BucketSearch.Config("", 3, 24, 256, 0, 4,
                        request.settings().integer(settings.maxFindings)),
                candidates, cancellation,
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String name, HttpRequestResponse evidence,
                                             List<String> differences) {
                        found.add(name);
                        request.handle().countFinding();
                    }

                    @Override
                    public void onAborted(String reason) {
                        log.warn("GraphQL mining aborted on " + target.url() + ": " + reason);
                    }
                },
                tested -> request.handle().countRequest());

        if (found.isEmpty() && suggested.isEmpty()) {
            log.info("no GraphQL fields discovered on " + target.url() + ": " + result.stats());
            return;
        }
        report(target, found, suggested, result, probe.get());

        // Fields discovered, so their arguments are worth a second pass.
        for (String field : found.subList(0, Math.min(found.size(), 5))) {
            cancellation.check();
            mineArguments(target, request, base, field, timeout, budget, cancellation);
        }
    }

    private void mineArguments(ScanTarget target, ScanRequest request, HttpRequest base,
                               String field, int timeout, MinerHttpClient.Budget budget,
                               Cancellation cancellation) {
        List<String> candidates = GraphQlQueries.candidatesFrom(
                wordlists.load(Wordlists.Bundled.PARAMS), 2_000);

        GraphQlProbeSender sender = new GraphQlProbeSender(http, base, target.host(),
                GraphQlProbeSender.Mode.ARGUMENT, field, timeout, budget, cancellation);

        List<String> found = new ArrayList<>();
        new BucketSearch(log).run(sender,
                new BucketSearch.Config("", 3, 16, 128, 0, 4, 25),
                candidates, cancellation,
                new BucketSearch.Observer() {
                    @Override
                    public void onDiscovered(String name, HttpRequestResponse evidence,
                                             List<String> differences) {
                        found.add(name);
                    }
                },
                tested -> {
                });

        if (found.isEmpty()) {
            return;
        }
        List<Evidence> rows = new ArrayList<>();
        for (String argument : found) {
            rows.add(Evidence.of(argument, "argument of " + field));
        }
        sink.accept(FindingDraft.of(FindingType.SECRET_INPUT, new LiveEvidenceRef(target.message()))
                .title("GraphQL arguments on " + field)
                .discriminator("graphql-arg " + field)
                .severity(Severity.INFORMATION)
                .confidence(Confidence.FIRM)
                .detail(found.size() + " argument(s) accepted by the GraphQL field '" + field
                        + "', discovered without introspection.")
                .attribute("field", field)
                .evidence(rows)
                .build());
    }

    private void report(ScanTarget target, List<String> found, Set<String> suggested,
                        BucketSearch.Result result, HttpRequestResponse evidence) {
        List<Evidence> rows = new ArrayList<>();
        for (String field : found) {
            rows.add(Evidence.of(field, "field exists on the root type"));
        }
        for (String name : suggested) {
            rows.add(Evidence.of(name, "named in the server's own error suggestions"));
        }

        sink.accept(FindingDraft.of(FindingType.SECRET_INPUT, new LiveEvidenceRef(evidence))
                .title("GraphQL schema enumerated without introspection")
                .discriminator("graphql-fields")
                .severity(Severity.MEDIUM)
                .confidence(Confidence.FIRM)
                .detail(found.size() + " GraphQL field(s) discovered on a schema with "
                        + "introspection disabled.\n\nDisabling introspection is often treated "
                        + "as sufficient to keep a schema private, but the server still has to "
                        + "reveal whether a field exists in order to reject an invalid query. "
                        + "Binary search over a candidate list turns that into full "
                        + "enumeration at logarithmic cost.\n\n"
                        + (suggested.isEmpty() ? ""
                        : "The server also volunteered field names in its \"did you mean\" "
                        + "error suggestions, which discloses part of the schema outright.\n\n")
                        + result.stats())
                .attribute("fields", Integer.toString(found.size()))
                .evidence(rows)
                .build());
        log.info("GraphQL mining on " + target.url() + ": " + result.stats());
    }
}
