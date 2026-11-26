package com.ffffff.spidey.rules;

import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;

import java.util.List;

/**
 * What a skill's conditions are evaluated against: one endpoint, plus the handful of real
 * requests that were kept as exemplars of it.
 *
 * <p>Both halves are needed and they answer different questions. The template answers
 * aggregate ones - which parameters were ever seen here, which statuses, was this endpoint
 * ever reached with credentials - which no single request can. The exemplars answer
 * concrete ones that require actual bytes, such as whether a request body contains
 * {@code filename=}.
 *
 * <p>Exemplar conditions use "any" semantics: matching one exemplar is enough. An upload
 * endpoint that was exercised once with a file and four times without is still an upload
 * endpoint.
 */
public record MatchContext(EndpointTemplate template, List<HttpExchange> exemplars) {

    public MatchContext {
        exemplars = exemplars == null ? List.of() : List.copyOf(exemplars);
    }

    /** An id to hang evidence off when a condition matched the aggregate, not a message. */
    public String representativeExchangeId() {
        return exemplars.isEmpty() ? "" : exemplars.get(0).id();
    }
}
