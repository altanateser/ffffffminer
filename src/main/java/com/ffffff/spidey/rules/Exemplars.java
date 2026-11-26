package com.ffffff.spidey.rules;

import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Resolves each endpoint to the real request kept as its example.
 *
 * <p>Exists as one shared function because getting this wrong is silent. Two maps are in play -
 * exchanges keyed by <em>exchange id</em>, and the consumers that want them keyed by
 * <em>endpoint key</em> - and passing the first where the second is expected compiles, runs,
 * and simply finds nothing. That is exactly what happened in the AI pass: every lookup missed,
 * so the model never saw a real request, and the tests did not notice because they built their
 * own correctly-keyed map instead of calling production code. Everything now goes through here.
 */
public final class Exemplars {

    private Exemplars() {
    }

    /**
     * One example request per endpoint, keyed by endpoint key.
     *
     * <p>Takes the first exemplar the normalizer recorded that is still available, which is the
     * earliest observed request for that endpoint.
     */
    public static Map<String, HttpExchange> byEndpoint(List<EndpointTemplate> templates,
                                                       Map<String, HttpExchange> byExchangeId) {
        Map<String, HttpExchange> out = new LinkedHashMap<>();
        for (EndpointTemplate template : templates) {
            for (String id : template.exampleExchangeIds()) {
                HttpExchange exchange = byExchangeId.get(id);
                if (exchange != null) {
                    out.put(template.key(), exchange);
                    break;
                }
            }
        }
        return out;
    }

    /** Indexes exchanges by id. */
    public static Map<String, HttpExchange> byId(Collection<HttpExchange> exchanges) {
        Map<String, HttpExchange> out = new LinkedHashMap<>();
        for (HttpExchange exchange : exchanges) {
            out.put(exchange.id(), exchange);
        }
        return out;
    }
}
