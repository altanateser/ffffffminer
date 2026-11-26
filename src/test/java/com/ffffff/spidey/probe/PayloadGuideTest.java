package com.ffffff.spidey.probe;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The payload explanation: where it goes, what changes, why, and what would mean it worked.
 */
class PayloadGuideTest {

    private static ChecklistItem item(String skill, Payload payload) {
        return new ChecklistItem("id1", "s1", "key1", skill, "t", "Swap the object reference",
                "The endpoint never checks ownership.\n\nMore detail.", 5, 1.0, 1, 3.0, ItemStatus.TODO,
                Origin.SKILL_RULE, List.of(payload), List.of(), List.of(), "", Instant.EPOCH);
    }

    private static PayloadGuide.Explanation explain(String skill, Payload payload, HttpExchange observed) {
        EndpointTemplate template = TemplateBuilder.build(List.of(observed)).get(0);
        ChecklistItem item = item(skill, payload);
        return PayloadGuide.explain(item, payload, AttackPlanner.plan(item, template, observed));
    }

    @Test
    @DisplayName("a relative id is worked out, placed, and shown as a before-and-after")
    void relativeIdIsResolvedAndPreviewed() {
        PayloadGuide.Explanation e = explain("idor-bola", Payload.of("adjacent id", "id+1"),
                Fixtures.get("/api/orders/9913").authenticated().build());

        assertTrue(e.where().startsWith("Replaces the path segment"), e.where());
        assertTrue(e.sentAs().startsWith("9914"), e.sentAs());
        assertEquals("GET /api/orders/9913", e.before());
        assertEquals("GET /api/orders/9914", e.after());
        assertTrue(e.hasRequest());
        assertTrue(e.expect().contains("another user's object"), "the IDOR signal: " + e.expect());
        assertTrue(e.expect().contains("Compare with the original response"), e.expect());
        assertTrue(e.steps().getFirst().contains("Open in Repeater"), e.steps().toString());
        assertEquals("The endpoint never checks ownership.", e.why(), "the rationale's first paragraph");
    }

    @Test
    @DisplayName("a manual step is explained as one, not offered as a value to paste")
    void instructionIsAManualStep() {
        PayloadGuide.Explanation e = explain("idor-bola", Payload.of("drop Cookie", "(remove Cookie header)"),
                Fixtures.get("/api/orders/9913").authenticated().build());

        assertTrue(e.where().startsWith("Not a value to paste - a manual step: remove Cookie header"), e.where());
        assertFalse(e.hasRequest());
        assertTrue(e.steps().getFirst().contains("then remove Cookie header"), e.steps().toString());
    }

    @Test
    @DisplayName("an already-encoded value is decoded and flagged, so it is not encoded twice")
    void encodedValueIsDecoded() {
        Payload payload = new Payload("AI: nested", "%7Bme%7Bprofile%7Bname%7D%7D%7D", "checks nesting", true,
                "query parameter query", "profile data instead of an error");
        PayloadGuide.Explanation e = explain("graphql", payload, Fixtures.get("/graphql?query=x").build());

        assertEquals("{me{profile{name}}}", e.decoded());
        assertTrue(e.where().startsWith("Query parameter query."), "the model's own placement first: " + e.where());
        assertTrue(e.where().contains("spidEy tries it here: replaces the query parameter query"), e.where());
        assertTrue(e.expect().startsWith("profile data instead of an error"), e.expect());
        assertEquals("checks nesting", e.why());
        assertTrue(e.steps().stream().anyMatch(s -> s.contains("encoded twice")), e.steps().toString());
        assertTrue(e.steps().stream().anyMatch(s -> s.contains("test account")), "destructive is called out");
    }

    @Test
    @DisplayName("a JSON member is added to the body, and the preview shows the body")
    void jsonMemberGoesIntoTheBody() {
        PayloadGuide.Explanation e = explain("mass-assignment", Payload.of("role", "\"role\": \"admin\""),
                Fixtures.post("/api/users/7").json("{\"name\":\"a\"}").authenticated().build());

        assertEquals("Added to the JSON request body as a new field.", e.where());
        assertTrue(e.after().contains("\"role\""), e.after());
        assertFalse(e.before().contains("\"role\""), e.before());
    }

    @Test
    @DisplayName("a header payload is explained as a header, and the preview shows the header")
    void headerPayload() {
        PayloadGuide.Explanation e = explain("cors", Payload.of("attacker origin", "Origin: https://attacker.example"),
                Fixtures.get("/api/v2/me").reqHeader("Origin", "https://shop.example.com").build());

        assertEquals("Sets the Origin request header to https://attacker.example. Everything else is sent as observed.",
                e.where());
        assertEquals("GET /api/v2/me\nOrigin: https://shop.example.com", e.before());
        assertEquals("GET /api/v2/me\nOrigin: https://attacker.example", e.after());
        assertTrue(e.expect().contains("Access-Control-Allow-Origin"), "the CORS signal: " + e.expect());
    }

    @Test
    @DisplayName("percent signs that are not escapes are left alone, and plus stays plus")
    void decodingIsConservative() {
        assertEquals("", PayloadGuide.decodedForm("100% sure"));
        assertEquals("", PayloadGuide.decodedForm("a+b"));
        assertEquals("a+b c", PayloadGuide.decodedForm("a+b%20c"));
        assertEquals("café", PayloadGuide.decodedForm("caf%C3%A9"));
    }

    @Test
    @DisplayName("\"the matched parameter\" is explained as the input that made the skill match")
    void matchedParameterIsExplained() {
        HttpExchange observed = Fixtures.get("/find?keyword=boots&page=1").build();
        EndpointTemplate template = TemplateBuilder.build(List.of(observed)).get(0);
        Payload quote = new Payload("quote", "'", "", false, "the matched parameter", "");
        ChecklistItem item = item("user-skill", quote);

        PayloadGuide.Explanation placed = PayloadGuide.explain(item, quote,
                AttackPlanner.plan(item, template, observed, java.util.Set.of("keyword")));
        PayloadGuide.Explanation unplaced = PayloadGuide.explain(item, quote,
                AttackPlanner.plan(item, template, observed));

        assertTrue(placed.where().startsWith("Goes into the parameter that made this skill match"), placed.where());
        assertTrue(placed.where().contains("keyword"), placed.where());
        assertTrue(unplaced.where().contains("not sent automatically"), unplaced.where());
    }
}
