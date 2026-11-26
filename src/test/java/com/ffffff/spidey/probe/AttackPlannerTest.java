package com.ffffff.spidey.probe;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Evidence;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class AttackPlannerTest {

    private static ChecklistItem item(List<Payload> payloads) {
        return new ChecklistItem("id1", "s1", "key1", "sqli", "basic", "SQL injection",
                "because", 5, 1.0, 1, 8.0, ItemStatus.TODO, Origin.SKILL_RULE,
                payloads, List.of(), List.of(), "", Instant.EPOCH);
    }

    private static EndpointTemplate template(HttpExchange e) {
        return TemplateBuilder.build(List.of(e)).get(0);
    }

    @Test
    @DisplayName("without an observed request nothing is planned, and the reason is given")
    void needsAnExemplar() {
        HttpExchange e = Fixtures.get("/search?q=a").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("q", "'"))), template(e), null);

        assertTrue(plan.isEmpty());
        assertNull(plan.baseline());
        assertTrue(plan.warning().contains("Analyze history"), plan.warning());
    }

    @Test
    @DisplayName("the baseline is the observed request, unchanged")
    void baselineIsTheObservedRequest() {
        HttpExchange e = Fixtures.get("/search?q=shoes&page=2").reqHeader("Cookie", "s=1").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("q", "'"))), template(e), e);

        assertEquals("/search?q=shoes&page=2", plan.baseline().path());
        assertEquals("s=1", plan.baseline().headers().get("Cookie"));
    }

    @Test
    @DisplayName("one payload into one position per request")
    void oneAtATime() {
        HttpExchange e = Fixtures.get("/search?q=shoes&sort=asc").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(
                item(List.of(Payload.of("quote", "'"), Payload.of("or", "' OR 1=1--"))), template(e), e);

        assertEquals(4, plan.size(), "2 payloads x 2 params");
        for (ProbeRequest r : plan.requests()) {
            int changed = (r.path().contains("q=shoes") ? 0 : 1) + (r.path().contains("sort=asc") ? 0 : 1);
            assertEquals(1, changed, "exactly one parameter changed: " + r.path());
        }
    }

    @Test
    @DisplayName("payload values are encoded so they survive the wire intact")
    void payloadsAreEncoded() {
        HttpExchange e = Fixtures.get("/download?path=a.pdf").build();
        String path = AttackPlanner.plan(item(List.of(Payload.of("t", "../../../../etc/passwd"))),
                template(e), e).requests().get(0).path();

        assertTrue(path.contains("%2F"), path);
        assertFalse(path.contains("../"), path);
    }

    @Test
    @DisplayName("nested JSON fields are reached by path, not written as a dotted key")
    void nestedJson() {
        HttpExchange e = Fixtures.post("/api/x").json("{\"profile\":{\"role\":\"user\"},\"n\":1}").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("r", "admin"))), template(e), e);

        ProbeRequest role = plan.requests().stream()
                .filter(r -> r.reason().contains("profile.role")).findFirst().orElseThrow();
        assertTrue(role.body().contains("\"profile\":{\"role\":\"admin\"}"), role.body());
        assertFalse(role.body().contains("\"profile.role\""), "a dotted key is a different field");
    }

    @Test
    @DisplayName("a quote in a payload cannot break the JSON body")
    void jsonEscaping() {
        HttpExchange e = Fixtures.post("/api/x").json("{\"field\":\"v\"}").build();
        String body = AttackPlanner.plan(item(List.of(Payload.of("b", "a\"b\\c"))), template(e), e)
                .requests().get(0).body();

        assertTrue(com.ffffff.miner.core.Json.read(body) instanceof java.util.Map, body);
    }

    @Test
    @DisplayName("an upload filename is an insertion point")
    void uploadFilename() {
        HttpExchange e = Fixtures.post("/upload").multipart(
                "--X\nContent-Disposition: form-data; name=\"f\"; filename=\"me.png\"\n\nPNG\n--X--").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("ext", "shell.php.png"))), template(e), e);

        assertTrue(plan.requests().get(0).body().contains("filename=\"shell.php.png\""),
                plan.requests().get(0).body());
    }

    @Test
    @DisplayName("prose payloads that describe manual steps are never sent")
    void instructionsAreNotSent() {
        HttpExchange e = Fixtures.get("/x?q=1").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(
                Payload.of("drop auth", "(remove Authorization header)"), Payload.of("real", "'"))), template(e), e);

        assertEquals(1, plan.size());
        assertFalse(plan.requests().get(0).path().contains("remove"));
    }

    @Test
    @DisplayName("an endpoint with nothing to insert into says so")
    void noInsertionPoints() {
        HttpExchange e = Fixtures.get("/health").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("q", "'"))), template(e), e);

        assertTrue(plan.isEmpty());
        assertTrue(plan.warning().contains("Repeater"), plan.warning());
    }

    @Test
    @DisplayName("the blast radius is capped, and the cap is reported")
    void capIsReported() {
        List<Payload> many = new ArrayList<>();
        for (int i = 0; i < 40; i++) {
            many.add(Payload.of("p" + i, "value" + i));
        }
        HttpExchange e = Fixtures.get("/x?a=1&b=2&c=3&d=4&e=5").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(many), template(e), e);

        assertEquals(AttackPlanner.MAX_REQUESTS, plan.size());
        assertTrue(plan.warning().contains("Capped"), plan.warning());
    }

    @Test
    @DisplayName("a header payload sets that header, and is not pasted into the parameters")
    void headerPayloadSetsTheHeader() {
        HttpExchange e = Fixtures.get("/api/me?fields=a").reqHeader("Origin", "https://shop.example").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(
                item(List.of(Payload.of("evil", "Origin: https://attacker.example"))), template(e), e);

        assertEquals(1, plan.size(), "one request, not one per parameter");
        ProbeRequest r = plan.requests().get(0);
        assertEquals("/api/me?fields=a", r.path(), "the query is untouched");
        assertEquals("https://attacker.example", r.headers().get("Origin"));
        assertEquals(1, r.headers().keySet().stream().filter(k -> k.equalsIgnoreCase("origin")).count());
    }

    @Test
    @DisplayName("colons alone do not make a header: URLs and scheme payloads stay values")
    void notEveryColonIsAHeader() {
        assertNull(AttackPlanner.HeaderPayload.parse("https://example.org/"));
        assertNull(AttackPlanner.HeaderPayload.parse("javascript:void(0)"));
        assertNull(AttackPlanner.HeaderPayload.parse("Host: example.org"), "Host is always the real target's");
        assertNull(AttackPlanner.HeaderPayload.parse("Content-Type: "));
    }

    @Test
    @DisplayName("a placeholder header, or a part's Content-Type on an upload, is left to a human")
    void headersThatNeedAHuman() {
        HttpExchange api = Fixtures.get("/api/orgs/1/users").build();
        assertTrue(AttackPlanner.plan(item(List.of(Payload.of("tenant", "X-Tenant-Id: {other}"))),
                template(api), api).isEmpty());

        HttpExchange upload = Fixtures.post("/upload").multipart("--b\r\nContent-Disposition: form-data; "
                + "name=\"f\"; filename=\"a.txt\"\r\n\r\nhi\r\n--b--").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("png", "Content-Type: image/png"))),
                template(upload), upload);
        assertTrue(plan.requests().stream().noneMatch(r -> "image/png".equals(r.headers().get("Content-Type"))),
                "the request's own Content-Type must not be replaced on an upload");
    }

    @Test
    @DisplayName("a destructive payload is marked in its request, so the confirmation can say so")
    void destructiveIsMarked() {
        HttpExchange e = Fixtures.post("/api/orders/7").json("{\"a\":1}").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(
                new Payload("override", "X-HTTP-Method-Override: DELETE", "", true))), template(e), e);
        assertEquals(1, plan.size());
        assertTrue(plan.requests().get(0).reason().contains(AttackPlanner.DESTRUCTIVE), plan.requests().get(0).reason());
        assertEquals("DELETE", plan.requests().get(0).headers().get("X-HTTP-Method-Override"));
    }

    @Test
    @DisplayName("a payload equal to the value already there is not sent - that is the baseline again")
    void noOpSubstitutionsAreSkipped() {
        HttpExchange e = Fixtures.post("/login").form("username=ada&password=lab").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(Payload.of("user", "ada"))), template(e), e);

        assertEquals(1, plan.size(), "only the password position changes: " + plan.requests());
        assertEquals("username=ada&password=ada", plan.requests().get(0).body());
        assertTrue(plan.warning().contains("already there"), plan.warning());
    }

    @Test
    @DisplayName("the observed request's values are known, so a model repeating them can be caught")
    void observedValues() {
        HttpExchange e = Fixtures.post("/login?next=%2Fhome").form("username=ada&password=lab").build();
        assertEquals(java.util.Set.of("ada", "lab", "/home"), AttackPlanner.observedValues(template(e), e));
        assertTrue(AttackPlanner.observedValues(template(e), null).isEmpty());
    }

    private static Payload at(String name, String value, String where) {
        return new Payload(name, value, "", false, where, "");
    }

    @Test
    @DisplayName("a filename trick goes only into the filename, not into the {id} in the path")
    void filenamePayloadsGoOnlyIntoTheFilename() {
        HttpExchange upload = Fixtures.post("/api/v2/profile/7/avatar").multipart(
                "--b\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"me.png\"\r\n\r\nPNG\r\n--b--").build();
        AttackPlanner.Plan everywhere = AttackPlanner.plan(item(List.of(Payload.of("php", "shell.php"))),
                template(upload), upload);
        AttackPlanner.Plan targeted = AttackPlanner.plan(item(List.of(
                at("php", "shell.php", "the filename of the file's part in the multipart body"))), template(upload), upload);

        assertEquals(2, everywhere.size(), "without a place it tries both: " + everywhere.requests());
        assertEquals(1, targeted.size(), "with one, only the filename: " + targeted.requests());
        assertTrue(targeted.requests().get(0).body().contains("filename=\"shell.php\""));
        assertTrue(targeted.requests().get(0).path().endsWith("/7/avatar"), "the id is left alone");
    }

    @Test
    @DisplayName("a named query parameter gets the payload, the others do not")
    void namedParameterOnly() {
        HttpExchange e = Fixtures.get("/search?q=shoes&sort=asc").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(at("order", "desc,1", "query parameter sort"))),
                template(e), e);

        assertEquals(1, plan.size());
        assertTrue(plan.requests().get(0).path().contains("q=shoes"), plan.requests().get(0).path());
    }

    @Test
    @DisplayName("a place this request does not have, or no place at all, leaves every position open")
    void unknownPlaceFallsBackToAll() {
        HttpExchange e = Fixtures.get("/search?q=shoes&sort=asc").build();
        assertEquals(2, AttackPlanner.plan(item(List.of(at("x", "'", "the filename of the upload"))), template(e), e).size());
        assertEquals(2, AttackPlanner.plan(item(List.of(at("x", "'", "the parameter that carries a URL"))), template(e), e).size());
    }

    @Test
    @DisplayName("a payload written for a parameter the request lacks is left out, not sprayed into the others")
    void namedParameterAbsentIsSkipped() {
        HttpExchange e = Fixtures.get("/search?q=shoes&page=2").build();
        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(
                at("q-single-quote", "'", "query parameter q"),
                at("search-single-quote", "'", "query parameter search"))), template(e), e);

        assertEquals(1, plan.size(), "only the q payload, only into q: " + plan.requests());
        assertEquals("/search?q=%27&page=2", plan.requests().get(0).path());
        assertTrue(plan.warning().contains("search-single-quote"), plan.warning());
    }

    @Test
    @DisplayName("only a quoted word, or one that ends the phrase, is read as a parameter name")
    void parameterNamesAreReadStrictly() {
        assertEquals("q", AttackPlanner.nameAfter("query parameter q", "query parameter"));
        assertEquals("sort", AttackPlanner.nameAfter("query parameter 'sort'", "query parameter"));
        assertEquals("q", AttackPlanner.nameAfter("query parameter q (the search box)", "query parameter"));
        assertEquals("user.role", AttackPlanner.nameAfter("json field user.role", "field"));
        assertNull(AttackPlanner.nameAfter("the query parameter that carries the url", "query parameter"));

        HttpExchange e = Fixtures.get("/fetch?url=https://a.example&id=1").build();
        assertEquals(2, AttackPlanner.plan(item(List.of(at("x", "http://127.0.0.1/",
                "the query parameter that carries the URL"))), template(e), e).size(),
                "a description, not a name: every query parameter stays open");
    }

    @Test
    @DisplayName("a JSON key starting with @ or $ can be named, so a type-marker payload hits only that field")
    void symbolKeysCanBeNamed() {
        HttpExchange e = Fixtures.post("/api/objects").json("{\"@type\":\"Order\",\"id\":1}").build();
        AttackPlanner.Plan at = AttackPlanner.plan(item(List.of(at("unknown", "SpideyUnknownType", "JSON field @type"))),
                template(e), e);
        AttackPlanner.Plan dollar = AttackPlanner.plan(item(List.of(at("unknown", "SpideyUnknownType", "JSON field $type"))),
                template(e), e);

        assertEquals(1, at.size(), at.requests().toString());
        assertTrue(at.requests().get(0).body().contains("\"@type\":\"SpideyUnknownType\""), at.requests().get(0).body());
        assertTrue(dollar.isEmpty(), "this request has no $type, so that payload is left out");
    }

    @Test
    @DisplayName("\"the matched parameter\" goes into whichever input the skill matched on, and nowhere else")
    void matchedParameterOnly() {
        HttpExchange e = Fixtures.get("/find?keyword=shoes&page=1").build();
        Payload quote = at("quote", "'", "the matched parameter");

        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(quote)), template(e), e, Set.of("keyword"));

        assertEquals(1, plan.size(), plan.requests().toString());
        assertTrue(plan.requests().get(0).path().contains("keyword=%27"), plan.requests().get(0).path());
        assertTrue(plan.requests().get(0).path().contains("page=1"), "page is left alone");
    }

    @Test
    @DisplayName("with no matched input the payload is left out, and the plan says why")
    void matchedParameterAbsent() {
        HttpExchange e = Fixtures.get("/find?keyword=shoes&page=1").build();

        AttackPlanner.Plan plan = AttackPlanner.plan(item(List.of(at("quote", "'", "the matched parameter"))),
                template(e), e);

        assertTrue(plan.isEmpty(), plan.requests().toString());
        assertTrue(plan.warning().contains("made the skill match"), plan.warning());
    }

    @Test
    @DisplayName("a matched JSON object covers the fields inside it, and a matched {id} is the path segment")
    void matchedObjectAndPlaceholder() {
        HttpExchange json = Fixtures.post("/api/items").json("{\"filter\":{\"status\":\"open\"},\"limit\":5}").build();
        AttackPlanner.Plan inside = AttackPlanner.plan(item(List.of(at("q", "'", "the matched parameter"))),
                template(json), json, Set.of("filter"));
        assertEquals(1, inside.size(), inside.requests().toString());
        assertTrue(inside.requests().get(0).body().contains("\"status\":\"'\""), inside.requests().get(0).body());

        HttpExchange rest = Fixtures.get("/api/users/42?fields=name").build();
        AttackPlanner.Plan path = AttackPlanner.plan(item(List.of(at("q", "'", "the matched parameter"))),
                template(rest), rest, Set.of("{id}"));
        assertEquals(1, path.size(), path.requests().toString());
        assertTrue(path.requests().get(0).path().startsWith("/api/users/%27"), path.requests().get(0).path());
    }

    @Test
    @DisplayName("matched inputs are read back from the evidence, and only inputs the endpoint has count")
    void matchedInputsFromEvidence() {
        HttpExchange e = Fixtures.get("/api/users/42?q=shoes&next=/home").build();
        EndpointTemplate t = template(e);

        Set<String> matched = AttackPlanner.matchedInputs(t, List.of(
                new Evidence("x", "request-parameter", "q", 0, 0),
                new Evidence("x", "response-body", "q=shoes reflected", 10, 15),
                new Evidence("x", "response-header", "Location: /home  <-  next=/home", 0, 0),
                new Evidence("x", "request-line", "/{id}", 0, 0),
                new Evidence("x", "request-parameter", "nope", 0, 0),
                new Evidence("x", "response-body", "a=b", 0, 3),
                new Evidence("x", "request-header", "Content-Type: json", 0, 0)));

        assertEquals(Set.of("q", "next", "{id}"), matched);
    }

    @Test
    @DisplayName("a JSON path match counts, under its own label and under the old request-body one")
    void matchedJsonPaths() {
        HttpExchange e = Fixtures.post("/api/search").json("{\"filter\":\"x\",\"page\":1}").build();
        EndpointTemplate t = template(e);

        assertEquals(Set.of("filter"), AttackPlanner.matchedInputs(t,
                List.of(new Evidence("x", "request-json-field", "filter", 0, 0))));
        assertEquals(Set.of("filter"), AttackPlanner.matchedInputs(t,
                List.of(new Evidence("x", "request-body", "filter", 0, 0))));
        assertEquals(Set.of(), AttackPlanner.matchedInputs(t,
                List.of(new Evidence("x", "request-body", "\"filter\": \"", 0, 0))), "a body excerpt is not a path");
    }
}
