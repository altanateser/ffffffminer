package com.ffffff.miner.param.graphql;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.param.engine.ProbeSender;
import com.ffffff.miner.param.fingerprint.ResponseFeatures;
import com.ffffff.miner.task.Cancellation;

import java.util.List;
import java.util.Optional;

/**
 * Sends GraphQL probes so the bucketed binary search can mine a schema.
 *
 * <p>Mining a GraphQL schema with introspection disabled is the same problem the
 * parameter engine already solves: a very large candidate list, a cheap way to test many
 * at once, and a response difference that tells you whether any of them were real. The
 * only thing that changes is how a batch is expressed and what "different" looks like.
 *
 * <p>The signal is better than in ordinary parameter mining. A GraphQL server that
 * rejects a query names the offending field - {@code Cannot query field "xyz" on type
 * "Query"} - so an unknown field produces a specific, countable error. Batches are
 * therefore judged on how many field errors come back rather than on page shape.
 */
public final class GraphQlProbeSender implements ProbeSender {

    /** What to enumerate. */
    public enum Mode {
        /** Top-level fields on the root type. */
        FIELD,
        /** Arguments accepted by one known field. */
        ARGUMENT
    }

    private final MinerHttpClient http;
    private final HttpRequest base;
    private final String host;
    private final Mode mode;
    private final String parentField;
    private final int timeoutMs;
    private final MinerHttpClient.Budget budget;
    private final Cancellation cancellation;

    public GraphQlProbeSender(MinerHttpClient http, HttpRequest base, String host, Mode mode,
                              String parentField, int timeoutMs, MinerHttpClient.Budget budget,
                              Cancellation cancellation) {
        this.http = http;
        this.base = base;
        this.host = host;
        this.mode = mode;
        this.parentField = parentField;
        this.timeoutMs = timeoutMs;
        this.budget = budget;
        this.cancellation = cancellation;
    }

    @Override
    public Optional<Probe> send(List<String> names) {
        String query = (mode == Mode.FIELD) ? fieldQuery(names) : argumentQuery(names);
        HttpRequest request = base
                .withBody(GraphQlQueries.wrap(query))
                .withUpdatedHeader("Content-Type", "application/json")
                .withMethod("POST");

        long started = System.nanoTime();
        Optional<HttpRequestResponse> response =
                http.send(request, host, timeoutMs, budget, cancellation);
        long elapsed = (System.nanoTime() - started) / 1_000_000;

        return response.map(r -> new Probe(features(r, names), r, elapsed));
    }

    /**
     * Fingerprints the response, with the count of "unknown field" errors as the dominant
     * signal.
     *
     * <p>A batch where every name is unknown produces exactly as many errors as names. A
     * batch containing one real field produces one fewer, and that difference is what the
     * search detects - far more reliable than the page-shape diffing ordinary parameter
     * mining has to fall back on.
     */
    private ResponseFeatures features(HttpRequestResponse response, List<String> names) {
        ResponseFeatures base = ResponseFeatures.of(response, "");
        int[] values = base.values().clone();

        String body = MinerHttpClient.bodyOf(response);
        int unknown = GraphQlQueries.countUnknownFieldErrors(body);

        // Overwrite a slot that is meaningless for GraphQL with the count that matters,
        // so the existing invariant-demotion machinery works unchanged.
        values[ResponseFeatures.Feature.CANARY_REFLECTIONS.ordinal()] = names.size() - unknown;
        return com.ffffff.miner.param.fingerprint.TestFeatures.of(values);
    }

    private String fieldQuery(List<String> names) {
        if (names.isEmpty()) {
            return "{__typename}";
        }
        StringBuilder query = new StringBuilder("{");
        for (int i = 0; i < names.size(); i++) {
            // Aliased so duplicate leaf names cannot collide, and so the error message
            // still names the real field.
            query.append("a").append(i).append(':').append(names.get(i)).append(' ');
        }
        return query.append('}').toString();
    }

    private String argumentQuery(List<String> names) {
        if (names.isEmpty()) {
            return "{" + parentField + "}";
        }
        StringBuilder args = new StringBuilder();
        for (int i = 0; i < names.size(); i++) {
            if (i > 0) {
                args.append(", ");
            }
            // A deliberately wrong type: an unknown argument yields "unknown argument",
            // a known one yields a type error, and the two are distinguishable.
            args.append(names.get(i)).append(": null");
        }
        return "{" + parentField + "(" + args + ")}";
    }
}
