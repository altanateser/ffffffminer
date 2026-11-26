package com.ffffff.spidey.llm;

import com.ffffff.spidey.model.EndpointTemplate;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The anti-hallucination control, tested against the failures that actually happen.
 *
 * <p>Constrained decoding guarantees a parseable answer and nothing else. Everything here is
 * about the gap between "well-formed" and "true".
 */
class FindingValidatorTest {

    private static final Set<String> SKILLS = Set.of("ssrf", "file-upload", "idor-bola");

    private static final String PROMPT = """
            [1] GET /proxy/fetch
                host: shop.example.com   hits: 4   authenticated: no
                query params: timeout, url
            [2] POST /api/v2/profile/{id}/avatar
                host: shop.example.com   hits: 14   authenticated: yes
                request type: multipart/form-data
            """;

    private static final List<EndpointTemplate> BATCH = List.of(
            template("key-fetch", "GET", "/proxy/fetch"),
            template("key-avatar", "POST", "/api/v2/profile/{id}/avatar"));

    private static EndpointTemplate template(String key, String method, String path) {
        return new EndpointTemplate(key, method, "shop.example.com", 443, true, path,
                Set.of(), Set.of(), Set.of(), Set.of(), Set.of(), Set.of(200),
                1, false, false, false, List.of());
    }

    private static String findings(String body) {
        return "{\"findings\":[" + body + "]}";
    }

    @Test
    @DisplayName("a grounded finding is accepted and resolved to its endpoint")
    void acceptsGroundedFinding() {
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":1,"category":"ssrf","title":"url parameter reaches a fetcher",
                 "rationale":"the endpoint takes a url","evidence":"query params: timeout, url",
                 "confidence":"high"}
                """), BATCH, PROMPT, SKILLS);

        assertEquals(1, result.accepted().size(), result.rejected().toString());
        assertEquals("key-fetch", result.accepted().get(0).endpointKey());
        assertEquals("ssrf", result.accepted().get(0).category());
    }

    @Test
    @DisplayName("a finding whose evidence was never shown is dropped")
    void rejectsUngroundedEvidence() {
        // The classic hallucination: a header nobody sent, quoted with total confidence.
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":1,"category":"ssrf","title":"SSRF via X-Forwarded-Host",
                 "rationale":"the header is reflected",
                 "evidence":"X-Forwarded-Host: internal.example.com","confidence":"high"}
                """), BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertTrue(result.rejected().get(0).reason().contains("not present"),
                result.rejected().toString());
    }

    @Test
    @DisplayName("evidence too short to mean anything is dropped rather than trivially matching")
    void rejectsTrivialEvidence() {
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":1,"category":"ssrf","title":"something","rationale":"x",
                 "evidence":"url","confidence":"high"}
                """), BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertTrue(result.rejected().get(0).reason().contains("too short"));
    }

    @Test
    @DisplayName("a reference to an endpoint outside the batch is dropped")
    void rejectsOutOfRangeRef() {
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":7,"category":"ssrf","title":"x","rationale":"y",
                 "evidence":"query params: timeout, url","confidence":"low"}
                """), BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertTrue(result.rejected().get(0).reason().contains("not in the batch"));
    }

    @Test
    @DisplayName("an unknown category is dropped, so the taxonomy cannot drift")
    void rejectsUnknownCategory() {
        // The schema enum makes this unreachable from a constrained backend, but a
        // non-constraining one, or a future schema change, must not silently widen the
        // vocabulary - the whole point of the enum is that categories map to real skills.
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":1,"category":"open-redirect","title":"x","rationale":"y",
                 "evidence":"query params: timeout, url","confidence":"high"}
                """), BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertTrue(result.rejected().get(0).reason().contains("unknown category"));
    }

    @Test
    @DisplayName("evidence matches across reflowed whitespace and case")
    void normalisesWhitespace() {
        FindingValidator.Result result = FindingValidator.validate(findings("""
                {"ref":2,"category":"file-upload","title":"upload endpoint",
                 "rationale":"multipart","evidence":"REQUEST TYPE:    multipart/form-data",
                 "confidence":"medium"}
                """), BATCH, PROMPT, SKILLS);

        assertEquals(1, result.accepted().size(), result.rejected().toString());
    }

    @Test
    @DisplayName("an unparseable response is reported, not silently treated as no findings")
    void reportsUnparseable() {
        FindingValidator.Result result = FindingValidator.validate(
                "this is not json at all", BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertEquals(1, result.rejected().size());
        assertTrue(result.rejected().get(0).reason().contains("not parseable"));
    }

    @Test
    @DisplayName("an empty findings array is a valid answer, not an error")
    void emptyIsFine() {
        FindingValidator.Result result = FindingValidator.validate(
                "{\"findings\":[]}", BATCH, PROMPT, SKILLS);

        assertTrue(result.accepted().isEmpty());
        assertTrue(result.rejected().isEmpty());
    }

    @Test
    @DisplayName("model confidence maps onto a likelihood below any corroborated rule finding")
    void confidenceStaysBelowRules() {
        AiFinding high = new AiFinding("k", "ssrf", "t", "r", "e", "", "high");
        AiFinding low = new AiFinding("k", "ssrf", "t", "r", "e", "", "low");

        assertTrue(high.likelihood() > low.likelihood());
        // A rule matching three conditions scores 0.89; a model's best guess must not reach it.
        assertTrue(high.likelihood() < 0.89,
                "a model suggestion must never outrank a corroborated detection");
    }
}
