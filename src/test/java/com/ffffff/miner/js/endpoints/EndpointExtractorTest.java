package com.ffffff.miner.js.endpoints;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class EndpointExtractorTest {

    private static final RegexEngine ENGINE =
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    private static final EndpointExtractor AGGRESSIVE = new EndpointExtractor(ENGINE, true);
    private static final EndpointExtractor CONSERVATIVE = new EndpointExtractor(ENGINE, false);

    private static Set<String> extract(EndpointExtractor extractor, String code) {
        return extractor.extract(ScanBody.of(code.getBytes(StandardCharsets.ISO_8859_1)), false, 500)
                .stream().map(EndpointExtractor.Endpoint::value).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("finds the call shapes upstream missed entirely")
    void modernCallSites() {
        String code = """
                fetch("/api/v1/users").then(r=>r.json());
                await fetch(`/api/orders/${orderId}/items`);
                const xhr=new XMLHttpRequest();xhr.open("POST","/api/legacy/submit");
                axios.get("/api/profile");
                axios.post("/api/session/refresh", body);
                new WebSocket("wss://example.com/socket/live");
                api.request({url:"/api/config",method:"GET"});
                """;
        Set<String> found = extract(AGGRESSIVE, code);

        assertTrue(found.contains("/api/v1/users"), found.toString());
        assertTrue(found.contains("/api/orders/{PARAM}/items"), "template literal: " + found);
        assertTrue(found.contains("/api/legacy/submit"), "XHR: " + found);
        assertTrue(found.contains("/api/profile"), found.toString());
        assertTrue(found.contains("/api/session/refresh"), found.toString());
        assertTrue(found.contains("wss://example.com/socket/live"), "websocket: " + found);
        assertTrue(found.contains("/api/config"), "config object: " + found);
    }

    @Test
    @DisplayName("still finds the jQuery-style calls upstream did")
    void legacyCallSites() {
        Set<String> found = extract(AGGRESSIVE, "$.get('/legacy/api/list');$.post(\"/legacy/api/save\");");
        assertTrue(found.contains("/legacy/api/list"), found.toString());
        assertTrue(found.contains("/legacy/api/save"), found.toString());
    }

    @Test
    @DisplayName("template literals normalise so equivalent endpoints deduplicate")
    void templateNormalisation() {
        Set<String> found = extract(AGGRESSIVE,
                "fetch(`/api/users/${id}`);fetch(`/api/users/${userId}`);fetch(`/api/users/${u.id}`);");
        assertEquals(Set.of("/api/users/{PARAM}"), found,
                "three spellings of one endpoint should collapse to one");
    }

    @Test
    @DisplayName("MIME types are not mistaken for endpoints - the top false positive")
    void mimeTypesRejected() {
        Set<String> found = extract(AGGRESSIVE, """
                headers:{"Content-Type":"application/json","Accept":"text/html"};
                var t="image/png";var u="multipart/form-data";
                """);
        assertTrue(found.isEmpty(), "MIME types leaked through: " + found);
    }

    @Test
    @DisplayName("dates, regexes and asset paths are rejected")
    void otherNoiseRejected() {
        Set<String> found = extract(AGGRESSIVE, """
                var d="2024/01/15";var re=/^\\/api\\/[a-z]+$/;var p="[^/]+/gi";
                var css="/static/main.css";var img="/assets/logo.png";
                """);
        assertFalse(found.contains("2024/01/15"), "date: " + found);
        assertFalse(found.contains("/static/main.css"), "asset: " + found);
        assertFalse(found.contains("/assets/logo.png"), "asset: " + found);
    }

    @Test
    @DisplayName("aggressive mode picks up bare path literals, conservative does not")
    void aggressiveModeDifference() {
        String code = "const ROUTES={profile:\"/api/me\",admin:\"/admin/settings\"};";

        assertTrue(extract(AGGRESSIVE, code).contains("/api/me"));
        assertTrue(extract(AGGRESSIVE, code).contains("/admin/settings"));
        assertTrue(extract(CONSERVATIVE, code).isEmpty(),
                "conservative mode should only take recognised call sites");
    }

    @Test
    @DisplayName("router path tables are extracted")
    void routerTables() {
        Set<String> found = extract(AGGRESSIVE,
                "const routes=[{path:'/dashboard',c:A},{path:'/users/:id',c:B}];");
        assertTrue(found.contains("/dashboard"), found.toString());
        assertTrue(found.contains("/users/:id"), found.toString());
    }

    @Test
    @DisplayName("GraphQL operation names are captured")
    void graphqlOperations() {
        List<EndpointExtractor.Endpoint> found = AGGRESSIVE.extract(ScanBody.of(
                "const Q=gql`query GetUserProfile($id:ID!){user(id:$id){name}}`;"
                        .getBytes(StandardCharsets.ISO_8859_1)), false, 100);
        assertTrue(found.stream().anyMatch(e -> e.value().equals("GetUserProfile")
                && e.origin() == EndpointExtractor.Origin.GRAPHQL), found.toString());
    }

    @Test
    @DisplayName("the HTTP method is recorded where the call site reveals it")
    void methodIsRecorded() {
        List<EndpointExtractor.Endpoint> found = AGGRESSIVE.extract(
                ScanBody.of("axios.post(\"/api/create\");".getBytes(StandardCharsets.ISO_8859_1)),
                false, 100);
        assertTrue(found.stream().anyMatch(e -> e.value().equals("/api/create")
                && e.method().equals("POST")), found.toString());
    }

    @Test
    @DisplayName("clean library code yields nothing")
    void noFalsePositivesOnLibraryCode() {
        Set<String> found = extract(AGGRESSIVE, """
                !function(e,t){"use strict";var n=/^[a-z]+$/,r={a:1,b:2};
                function s(e){return e.split("/").filter(Boolean)}
                e.version="4.17.21";e.parse=function(t){return JSON.parse(t)}}(this);
                """);
        assertTrue(found.isEmpty(), "false positives: " + found);
    }

    @Test
    @DisplayName("results are capped")
    void resultsAreCapped() {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 500; i++) {
            sb.append("fetch(\"/api/item").append(i).append("\");");
        }
        List<EndpointExtractor.Endpoint> found = AGGRESSIVE.extract(
                ScanBody.of(sb.toString().getBytes(StandardCharsets.ISO_8859_1)), false, 50);
        assertTrue(found.size() <= 50, "got " + found.size());
    }

    @Test
    @DisplayName("OpenAPI documents are parsed structurally, not pattern-matched")
    void openApiParsing() {
        String document = """
                {"openapi":"3.0.0","info":{"title":"t","version":"1"},
                 "paths":{"/users":{"get":{},"post":{}},
                          "/users/{id}":{"delete":{}},
                          "/internal/debug":{"get":{}}}}
                """;
        ScanBody body = ScanBody.of(document.getBytes(StandardCharsets.ISO_8859_1));
        assertTrue(OpenApiExtractor.looksLikeOpenApi(body));

        List<EndpointExtractor.Endpoint> found = OpenApiExtractor.extract(body, 100);
        Set<String> pairs = found.stream()
                .map(e -> e.method() + " " + e.value()).collect(Collectors.toSet());

        assertTrue(pairs.contains("GET /users"), pairs.toString());
        assertTrue(pairs.contains("POST /users"), pairs.toString());
        assertTrue(pairs.contains("DELETE /users/{id}"), pairs.toString());
        assertTrue(pairs.contains("GET /internal/debug"), pairs.toString());
    }

    @Test
    @DisplayName("a Swagger 2 basePath is prepended")
    void swaggerBasePath() {
        String document = """
                {"swagger":"2.0","basePath":"/api/v2","paths":{"/pets":{"get":{}}}}
                """;
        List<EndpointExtractor.Endpoint> found = OpenApiExtractor.extract(
                ScanBody.of(document.getBytes(StandardCharsets.ISO_8859_1)), 100);
        assertTrue(found.stream().anyMatch(e -> e.value().equals("/api/v2/pets")), found.toString());
    }

    @Test
    @DisplayName("a malformed OpenAPI document does not throw")
    void malformedOpenApi() {
        ScanBody body = ScanBody.of("{\"openapi\":\"3.0\",\"paths\":".getBytes(StandardCharsets.ISO_8859_1));
        assertTrue(OpenApiExtractor.extract(body, 100).isEmpty());
    }
}
