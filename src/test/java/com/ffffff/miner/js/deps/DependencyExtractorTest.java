package com.ffffff.miner.js.deps;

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

class DependencyExtractorTest {

    private static final RegexEngine ENGINE =
            new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    private static final DependencyExtractor EXTRACTOR = new DependencyExtractor(ENGINE);

    private static List<DependencyExtractor.Reference> extract(String url, String body) {
        return EXTRACTOR.extract(ScanBody.of(body.getBytes(StandardCharsets.ISO_8859_1)), url);
    }

    private static Set<String> names(String url, String body) {
        return extract(url, body).stream()
                .map(DependencyExtractor.Reference::name).collect(Collectors.toSet());
    }

    @Test
    @DisplayName("a package.json is parsed structurally, including every dependency section")
    void packageJson() {
        String json = """
                {"name":"app","version":"1.0.0",
                 "dependencies":{"react":"^18.2.0","@acme/internal-ui":"1.4.0"},
                 "devDependencies":{"vitest":"^1.0.0"},
                 "peerDependencies":{"typescript":"5.x"},
                 "optionalDependencies":{"fsevents":"^2.3.0"}}
                """;
        Set<String> found = names("https://example.com/package.json", json);
        assertTrue(found.containsAll(
                Set.of("react", "@acme/internal-ui", "vitest", "typescript", "fsevents")), found.toString());
    }

    @Test
    @DisplayName("nested objects do not break parsing, as they did with a regex")
    void nestedObjectsParse() {
        // Upstream matched dependencies with `dependencies...\{(.*?)}?`, which stops at
        // the first closing brace and mangles anything nested.
        String json = """
                {"scripts":{"build":"tsc","test":"vitest"},
                 "dependencies":{"lodash":"4.17.21"},
                 "jest":{"moduleNameMapper":{"^@/(.*)$":"<rootDir>/src/$1"}}}
                """;
        Set<String> found = names("https://example.com/package.json", json);
        assertTrue(found.contains("lodash"), found.toString());
        assertFalse(found.contains("build"), "script names are not dependencies: " + found);
    }

    @Test
    @DisplayName("node_modules paths in bundles and source maps are picked up")
    void nodeModulesPaths() {
        Set<String> found = names("https://example.com/app.js.map",
                "\"sources\":[\"webpack:///./node_modules/axios/lib/axios.js\","
                        + "\"webpack:///./node_modules/@internal/widgets/index.js\"]");
        assertTrue(found.contains("axios"), found.toString());
        assertTrue(found.contains("@internal/widgets"), found.toString());
    }

    @Test
    @DisplayName("bare ESM and CommonJS specifiers are packages, relative paths are not")
    void importSpecifiers() {
        Set<String> found = names("https://example.com/app.js", """
                import React from "react";
                import {x} from '@scope/pkg';
                import local from "./components/Button";
                import other from "../lib/util";
                const fs = require("node-fetch");
                const rel = require("./config");
                """);
        assertTrue(found.contains("react"), found.toString());
        assertTrue(found.contains("@scope/pkg"), found.toString());
        assertTrue(found.contains("node-fetch"), found.toString());
        assertFalse(found.contains("./components/Button"), found.toString());
        assertFalse(found.contains("./config"), found.toString());
    }

    @Test
    @DisplayName("an import map names packages")
    void importMap() {
        Set<String> found = names("https://example.com/importmap.json",
                "{\"imports\":{\"lit\":\"/vendor/lit.js\",\"@acme/core/\":\"/vendor/core/\"}}");
        assertTrue(found.contains("lit"), found.toString());
        assertTrue(found.contains("@acme/core"), "trailing slash should be trimmed: " + found);
    }

    @Test
    @DisplayName("composer.json maps to Packagist, not npm")
    void composerJson() {
        List<DependencyExtractor.Reference> found = extract("https://example.com/composer.json",
                "{\"require\":{\"monolog/monolog\":\"^3.0\",\"php\":\">=8.1\",\"ext-json\":\"*\"}}");

        assertTrue(found.stream().anyMatch(r -> r.name().equals("monolog/monolog")
                && r.ecosystem() == Ecosystem.PACKAGIST), found.toString());
        assertTrue(found.stream().noneMatch(r -> r.name().equals("php")),
                "platform requirements are not packages: " + found);
        assertTrue(found.stream().noneMatch(r -> r.name().startsWith("ext-")), found.toString());
    }

    @Test
    @DisplayName("go.mod, requirements.txt and Gemfile map to their own ecosystems")
    void otherEcosystems() {
        List<DependencyExtractor.Reference> go = extract("https://example.com/go.mod", """
                module example.com/app
                require (
                    github.com/gin-gonic/gin v1.9.1
                    golang.org/x/text v0.14.0
                )
                """);
        assertTrue(go.stream().anyMatch(r -> r.name().equals("github.com/gin-gonic/gin")
                && r.ecosystem() == Ecosystem.GO), go.toString());

        List<DependencyExtractor.Reference> py = extract("https://example.com/requirements.txt", """
                # comment
                requests==2.31.0
                django>=4.2
                -e .
                """);
        assertTrue(py.stream().anyMatch(r -> r.name().equals("requests")
                && r.ecosystem() == Ecosystem.PYPI), py.toString());
        assertTrue(py.stream().anyMatch(r -> r.name().equals("django")), py.toString());

        List<DependencyExtractor.Reference> rb = extract("https://example.com/Gemfile",
                "source 'https://rubygems.org'\ngem 'rails', '~> 7.0'\ngem \"puma\"\n");
        assertTrue(rb.stream().anyMatch(r -> r.name().equals("rails")
                && r.ecosystem() == Ecosystem.RUBYGEMS), rb.toString());
        assertTrue(rb.stream().anyMatch(r -> r.name().equals("puma")), rb.toString());
    }

    @Test
    @DisplayName("versions that resolve outside the public registry are recognised")
    void nonRegistryVersions() {
        // These cannot be confused, so reporting them as unclaimed would be a false
        // positive.
        assertTrue(DependencyExtractor.isNonRegistryVersion("git+https://github.com/a/b.git"));
        assertTrue(DependencyExtractor.isNonRegistryVersion("file:../local-pkg"));
        assertTrue(DependencyExtractor.isNonRegistryVersion("workspace:*"));
        assertTrue(DependencyExtractor.isNonRegistryVersion("github:acme/widget"));
        assertTrue(DependencyExtractor.isNonRegistryVersion("link:../shared"));

        assertFalse(DependencyExtractor.isNonRegistryVersion("^18.2.0"));
        assertFalse(DependencyExtractor.isNonRegistryVersion("1.0.0"));
        assertFalse(DependencyExtractor.isNonRegistryVersion(""));
    }

    @Test
    @DisplayName("npm name rules reject what npm itself would reject")
    void npmNameValidation() {
        assertTrue(Ecosystem.NPM.isValidName("lodash"));
        assertTrue(Ecosystem.NPM.isValidName("@scope/pkg"));
        assertTrue(Ecosystem.NPM.isValidName("some-pkg.js"));

        assertFalse(Ecosystem.NPM.isValidName("UPPERCASE"));
        assertFalse(Ecosystem.NPM.isValidName(".hidden"));
        assertFalse(Ecosystem.NPM.isValidName("_private"));
        assertFalse(Ecosystem.NPM.isValidName("has space"));
        assertFalse(Ecosystem.NPM.isValidName("node_modules"));
        assertFalse(Ecosystem.NPM.isValidName("has'quote"));
        assertFalse(Ecosystem.NPM.isValidName("a".repeat(215)));
        assertFalse(Ecosystem.NPM.isValidName(""));
    }

    @Test
    @DisplayName("each ecosystem builds a sane lookup URL")
    void lookupUrls() {
        assertEquals("https://registry.npmjs.org/lodash", Ecosystem.NPM.lookupUrl("lodash"));
        assertEquals("https://pypi.org/pypi/requests/json", Ecosystem.PYPI.lookupUrl("requests"));
        assertEquals("https://crates.io/api/v1/crates/serde", Ecosystem.CRATES.lookupUrl("serde"));
        // The Go proxy requires uppercase to be escaped as !lowercase.
        assertTrue(Ecosystem.GO.lookupUrl("github.com/BurntSushi/toml")
                .contains("github.com/!burnt!sushi/toml"), Ecosystem.GO.lookupUrl("github.com/BurntSushi/toml"));
        assertTrue(Ecosystem.MAVEN.lookupUrl("com.google.guava:guava").contains("g:%22com.google.guava%22"));
    }

    @Test
    @DisplayName("only a definite 404 means unclaimed; an outage means unknown")
    void verdictInterpretation() {
        // Reporting "unregistered package" because a registry returned 503 would be a
        // high-severity false positive.
        assertEquals(Ecosystem.Verdict.UNCLAIMED, Ecosystem.NPM.interpret(404, ""));
        assertEquals(Ecosystem.Verdict.CLAIMED, Ecosystem.NPM.interpret(200, "{}"));
        assertEquals(Ecosystem.Verdict.UNKNOWN, Ecosystem.NPM.interpret(503, ""));
        assertEquals(Ecosystem.Verdict.UNKNOWN, Ecosystem.NPM.interpret(429, ""));
        assertEquals(Ecosystem.Verdict.UNKNOWN, Ecosystem.NPM.interpret(-1, ""));

        // Maven answers 200 with a count instead of 404ing.
        assertEquals(Ecosystem.Verdict.UNCLAIMED,
                Ecosystem.MAVEN.interpret(200, "{\"response\":{\"numFound\":0,\"docs\":[]}}"));
        assertEquals(Ecosystem.Verdict.CLAIMED,
                Ecosystem.MAVEN.interpret(200, "{\"response\":{\"numFound\":1,\"docs\":[{}]}}"));
    }

    @Test
    @DisplayName("scoped names yield their organisation")
    void scopeParsing() {
        assertEquals("acme", RegistryClient.scopeOf("@acme/widget").orElseThrow());
        assertTrue(RegistryClient.scopeOf("lodash").isEmpty());
        assertTrue(RegistryClient.scopeOf("@nolash").isEmpty());
    }

    @Test
    @DisplayName("the same package referenced many ways is extracted once")
    void deduplication() {
        List<DependencyExtractor.Reference> found = extract("https://example.com/app.js",
                "require(\"axios\");import a from \"axios\";/node_modules/axios/index.js");
        assertEquals(1, found.stream().filter(r -> r.name().equals("axios")).count(), found.toString());
    }
}
