package com.ffffff.spidey.llm;

import com.ffffff.miner.core.Json;
import com.ffffff.spidey.model.EndpointTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Checks what a model returned against what it was shown, and discards the rest.
 *
 * <p>Constrained decoding guarantees the answer <em>parses</em>. It guarantees nothing about
 * whether the answer is true, and the failures that actually occur at 8-30B are semantic:
 * a header that was never sent, a parameter that does not exist, a confident claim about
 * server-side behaviour that no observation supports.
 *
 * <p>The strongest available defence is also the cheapest and is entirely deterministic:
 * <b>require the model to quote its evidence, then verify that the quote is a literal
 * substring of the prompt it was given.</b> A hallucinated finding almost never survives it,
 * because the hallucinated detail is precisely the part that is not in the text. Anything
 * that fails is dropped rather than downgraded - a security tool that reports unverifiable
 * findings trains its user to ignore it.
 */
public final class FindingValidator {

    /**
     * Shortest evidence accepted.
     *
     * <p>Without a floor, a model quoting {@code "id"} or {@code "/"} passes the substring
     * check trivially and the control becomes decorative.
     */
    private static final int MIN_EVIDENCE_CHARS = 8;

    /** Why a proposed finding was rejected. Surfaced so the pass is auditable, not magic. */
    public record Rejection(String title, String reason) {
    }

    public record Result(List<AiFinding> accepted, List<Rejection> rejected) {

        public Result {
            accepted = accepted == null ? List.of() : List.copyOf(accepted);
            rejected = rejected == null ? List.of() : List.copyOf(rejected);
        }

        public static Result empty() {
            return new Result(List.of(), List.of());
        }
    }

    private FindingValidator() {
    }

    /**
     * Parses and validates one batch response.
     *
     * @param json      the model's schema-conforming answer
     * @param batch     the endpoints the batch's {@code ref} numbers index into, in order
     * @param prompt    exactly what the model was shown, for the substring check
     * @param knownSkills valid category values
     */
    public static Result validate(String json, List<EndpointTemplate> batch,
                                  String prompt, Set<String> knownSkills) {
        List<AiFinding> accepted = new ArrayList<>();
        List<Rejection> rejected = new ArrayList<>();

        Object parsed;
        try {
            parsed = Json.read(json);
        } catch (RuntimeException e) {
            return new Result(List.of(), List.of(new Rejection("(whole batch)",
                    "response was not parseable JSON: " + e.getMessage())));
        }
        if (!(parsed instanceof Map<?, ?> root) || !(root.get("findings") instanceof List<?> findings)) {
            return Result.empty();
        }

        String haystack = normalise(prompt);

        for (Object entry : findings) {
            if (!(entry instanceof Map<?, ?> finding)) {
                continue;
            }
            String title = str(finding.get("title"));

            int ref = (int) asLong(finding.get("ref"));
            if (ref < 1 || ref > batch.size()) {
                rejected.add(new Rejection(title, "refers to endpoint [" + ref + "], which was not in the batch"));
                continue;
            }
            EndpointTemplate endpoint = batch.get(ref - 1);

            String category = str(finding.get("category")).toLowerCase(Locale.ROOT);
            if (!knownSkills.contains(category)) {
                rejected.add(new Rejection(title, "unknown category '" + category + "'"));
                continue;
            }

            String evidence = str(finding.get("evidence"));
            if (evidence.length() < MIN_EVIDENCE_CHARS) {
                rejected.add(new Rejection(title, "evidence too short to verify"));
                continue;
            }
            if (!haystack.contains(normalise(evidence))) {
                rejected.add(new Rejection(title, "evidence is not present in the supplied traffic"));
                continue;
            }
            if (title.isBlank()) {
                rejected.add(new Rejection("(untitled)", "no title"));
                continue;
            }

            accepted.add(new AiFinding(
                    endpoint.key(),
                    category,
                    title,
                    str(finding.get("rationale")),
                    evidence,
                    str(finding.get("payload")),
                    str(finding.get("confidence"))));
        }
        return new Result(accepted, rejected);
    }

    /**
     * Normalises for comparison: lower-cased, whitespace collapsed.
     *
     * <p>Loose enough that a model reflowing a quote across lines still matches, strict enough
     * that it cannot invent a parameter name and have it pass.
     */
    private static String normalise(String text) {
        return text == null ? "" : com.ffffff.spidey.model.Text.collapseWhitespace(text.toLowerCase(Locale.ROOT));
    }

    private static String str(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static long asLong(Object value) {
        return switch (value) {
            case Number n -> n.longValue();
            case String s -> {
                try {
                    yield Long.parseLong(s.trim());
                } catch (NumberFormatException e) {
                    yield -1L;
                }
            }
            case null, default -> -1L;
        };
    }
}
