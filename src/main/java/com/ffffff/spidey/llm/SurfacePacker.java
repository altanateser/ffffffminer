package com.ffffff.spidey.llm;

import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Surface;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Turns a batch of endpoints into the text a model actually sees.
 *
 * <p>Endpoints, never raw traffic. That is the compression that makes this feasible at all -
 * fifty thousand requests collapse to a few hundred templates, and eight hundred templates
 * fit in a single 32k call. It is also, measurably, the better prompt: given templates rather
 * than one raw request, a 14B model correctly identified mass assignment on an {@code is_admin}
 * field, path traversal on a {@code path} parameter and a business-logic flaw on a transfer
 * endpoint - findings it did not reach when shown the requests one at a time. Aggregates are
 * signal; session-specific values are noise priced at base64 rates.
 *
 * <p>Endpoints are numbered, and the schema asks the model to answer with a number. A model
 * that has to retype a URL will eventually retype it wrong; an integer index either resolves
 * or it does not.
 */
public final class SurfacePacker {

    /**
     * Endpoints per call.
     *
     * <p>Measured at roughly 3.3 s and 85 output tokens per endpoint, so ten is about half a
     * minute of work - long enough to be worth a round trip, short enough that results stream
     * into the checklist while the run continues and a cancel is never far away.
     */
    public static final int DEFAULT_BATCH_SIZE = 10;

    private final Redactor redactor;

    public SurfacePacker(Redactor redactor) {
        this.redactor = redactor;
    }

    /** One packed batch: the prompt text and the endpoints its numbering refers to. */
    public record Packed(String prompt, List<EndpointTemplate> endpoints, int estimatedTokens) {
    }

    /**
     * Packs a batch.
     *
     * @param exemplars   one real request per endpoint, by endpoint key, or empty
     * @param surfaces    what the rule engine already found, so the model is told not to repeat it
     * @param tokenBudget tokens available for this content
     */
    public Packed pack(List<EndpointTemplate> batch,
                       Map<String, HttpExchange> exemplars,
                       Map<String, List<Surface>> surfaces,
                       int tokenBudget) {
        StringBuilder out = new StringBuilder(4096);
        out.append("Observed endpoints, already normalised. Path segments in braces are ")
                .append("caller-supplied values.\n\n");

        List<EndpointTemplate> included = new ArrayList<>();
        int used = TokenBudget.estimate(out.toString(), TokenBudget.Kind.PROSE);

        for (EndpointTemplate template : batch) {
            String block = renderEndpoint(included.size() + 1, template,
                    exemplars.get(template.key()), surfaces.get(template.key()));
            int cost = TokenBudget.estimate(block, TokenBudget.Kind.HTTP_HEADERS);
            if (!included.isEmpty() && used + cost > tokenBudget) {
                break;
            }
            out.append(block);
            used += cost;
            included.add(template);
        }
        return new Packed(out.toString(), List.copyOf(included), used);
    }

    /** Splits templates into batches of {@link #DEFAULT_BATCH_SIZE}. */
    public static List<List<EndpointTemplate>> batches(List<EndpointTemplate> templates, int batchSize) {
        int size = Math.max(1, batchSize);
        List<List<EndpointTemplate>> out = new ArrayList<>();
        for (int i = 0; i < templates.size(); i += size) {
            out.add(templates.subList(i, Math.min(templates.size(), i + size)));
        }
        return out;
    }

    private String renderEndpoint(int index, EndpointTemplate template,
                                  HttpExchange exemplar, List<Surface> found) {
        StringBuilder out = new StringBuilder(512);
        out.append('[').append(index).append("] ").append(template.method()).append(' ')
                .append(template.templatePath()).append('\n');
        out.append("    host: ").append(template.host())
                .append("   hits: ").append(template.hitCount())
                .append("   authenticated: ").append(template.authenticated() ? "yes" : "no")
                .append('\n');

        if (!template.statuses().isEmpty()) {
            out.append("    statuses: ").append(template.statuses()).append('\n');
        }
        if (!template.queryParams().isEmpty()) {
            out.append("    query params: ").append(String.join(", ", template.queryParams())).append('\n');
        }
        if (!template.bodyParams().isEmpty()) {
            out.append("    body params: ").append(String.join(", ", template.bodyParams())).append('\n');
        }
        if (!template.jsonPaths().isEmpty()) {
            out.append("    json fields: ").append(String.join(", ", template.jsonPaths())).append('\n');
        }
        if (!template.requestContentTypes().isEmpty()) {
            out.append("    request type: ").append(String.join(", ", template.requestContentTypes())).append('\n');
        }
        if (!template.responseContentTypes().isEmpty()) {
            out.append("    response type: ").append(String.join(", ", template.responseContentTypes())).append('\n');
        }

        // Telling the model what the rules already found stops it re-reporting them, which is
        // most of what an unguided second pass otherwise produces.
        if (found != null && !found.isEmpty()) {
            List<String> names = found.stream().map(Surface::skillId).distinct().toList();
            out.append("    already detected by rules: ").append(String.join(", ", names)).append('\n');
        }

        if (exemplar != null) {
            out.append("    example request:\n");
            out.append(renderExemplar(exemplar));
        }
        out.append('\n');
        return out.toString();
    }

    /** A redacted, trimmed sketch of one real request. */
    private String renderExemplar(HttpExchange exchange) {
        StringBuilder out = new StringBuilder(256);
        out.append("      ").append(exchange.method()).append(' ')
                .append(exchange.pathAndQuery()).append('\n');

        for (Header header : exchange.requestHeaders()) {
            String name = header.lowerName();
            // Headers that are pure boilerplate cost tokens and carry nothing.
            if (name.equals("accept-encoding") || name.equals("accept-language")
                    || name.equals("connection") || name.equals("user-agent")
                    || name.equals("sec-fetch-dest") || name.equals("sec-fetch-mode")
                    || name.equals("sec-fetch-site") || name.startsWith("sec-ch-ua")) {
                continue;
            }
            String placeholder = Redactor.HEADER_PLACEHOLDERS.get(name);
            out.append("      ").append(header.name()).append(": ")
                    .append(placeholder != null ? placeholder : redactor.redact(header.value()))
                    .append('\n');
        }

        String body = exchange.requestBody();
        if (!body.isBlank()) {
            String redacted = redactor.redact(body);
            out.append("      body: ")
                    .append(TokenBudget.fit(oneLine(redacted), 120, TokenBudget.classify(redacted)))
                    .append('\n');
        }
        return out.toString();
    }

    private static String oneLine(String text) {
        return com.ffffff.spidey.model.Text.collapseWhitespace(text);
    }

    /**
     * The JSON Schema the sampler is constrained to.
     *
     * <p>{@code category} is an enum of the loaded skill ids, and that single detail is what
     * fixes the taxonomy problem. Left as free text, a local model calls a {@code ?url=}
     * parameter an "Open Redirect" when it means SSRF - measured, not hypothetical. As an enum
     * the sampler cannot emit anything outside the vocabulary, so the mapping happens during
     * decoding instead of being repaired afterwards.
     *
     * <p>There is deliberately no field for a CVE identifier. Small models recall CVE
     * <em>formatting</em> perfectly and CVE <em>content</em> not at all, which is the worst
     * possible combination; the only reliable fix is to make the field unrepresentable.
     */
    public static String findingsSchema(List<String> skillIds) {
        StringBuilder categories = new StringBuilder();
        for (String id : skillIds) {
            if (categories.length() > 0) {
                categories.append(',');
            }
            categories.append('"').append(id.replace("\"", "")).append('"');
        }
        if (categories.length() == 0) {
            categories.append("\"other\"");
        }
        return """
                {
                  "type": "object",
                  "additionalProperties": false,
                  "required": ["findings"],
                  "properties": {
                    "findings": {
                      "type": "array",
                      "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["ref", "category", "title", "rationale", "evidence", "confidence"],
                        "properties": {
                          "ref": {"type": "integer"},
                          "category": {"type": "string", "enum": [%s]},
                          "title": {"type": "string"},
                          "rationale": {"type": "string"},
                          "evidence": {"type": "string"},
                          "payload": {"type": "string"},
                          "confidence": {"type": "string", "enum": ["high", "medium", "low"]}
                        }
                      }
                    }
                  }
                }
                """.formatted(categories.toString());
    }

    /**
     * The instruction block appended to the <em>end</em> of the user turn.
     *
     * <p>Repeated at the end on purpose. When a prompt overflows, Ollama discards the front -
     * which is where the system prompt lives - and says nothing about it. Restating the
     * contract last means the rules survive the one failure mode that would otherwise remove
     * them silently.
     */
    public static String outputContract() {
        return """

                ---
                Answer with JSON only, matching the required schema.

                Rules:
                - "ref" must be the bracketed number of an endpoint listed above.
                - "evidence" must be text copied VERBATIM from that endpoint's block. If you
                  cannot copy exact supporting text, do not report the finding.
                - Be specific to the endpoint. "Test for SQL injection" applies everywhere and
                  is worth nothing; "the `sort` parameter names a column and is interpolated
                  into ORDER BY" is a finding.
                - Where a concrete payload follows from what you observed, put it in "payload".
                - Never invent header names, parameters, versions or identifiers.
                - Report nothing the observed data does not support.
                """;
    }
}
