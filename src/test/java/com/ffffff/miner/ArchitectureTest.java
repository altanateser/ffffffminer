package com.ffffff.miner;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Enforces the layering the whole design rests on.
 *
 * <p>Without this the rules are just a comment in the plan. The one that matters most is
 * that the UI never imports an engine: it is what lets an engine register a scan and get
 * a menu entry and a settings editor for free, and it is exactly the rule that quietly
 * erodes the first time someone needs "just one" direct reference.
 */
class ArchitectureTest {

    private static final Path SOURCE_ROOT = Path.of("src/main/java/com/ffffff/miner");

    private record SourceFile(Path path, String packageName, List<String> imports) {
    }

    private static List<SourceFile> sources() throws IOException {
        List<SourceFile> files = new ArrayList<>();
        try (Stream<Path> stream = Files.walk(SOURCE_ROOT)) {
            for (Path path : stream.filter(p -> p.toString().endsWith(".java")).toList()) {
                String text = Files.readString(path, StandardCharsets.UTF_8);
                String packageName = "";
                List<String> imports = new ArrayList<>();
                for (String line : text.split("\n")) {
                    String trimmed = line.trim();
                    if (trimmed.startsWith("package ")) {
                        packageName = trimmed.substring(8).replace(";", "").trim();
                    } else if (trimmed.startsWith("import ")) {
                        imports.add(trimmed.substring(7).replace(";", "").replace("static ", "").trim());
                    } else if (trimmed.startsWith("public ") || trimmed.startsWith("final ")) {
                        break; // past the header
                    }
                }
                files.add(new SourceFile(path, packageName, imports));
            }
        }
        return files;
    }

    @Test
    @DisplayName("the UI and menu never import an engine")
    void uiDoesNotDependOnEngines() throws IOException {
        // This is the rule that makes the scan registry worth having. Break it and adding
        // a scan starts requiring UI edits again, which is exactly what upstream did.
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            boolean isUi = file.packageName().startsWith("com.ffffff.miner.ui")
                    || file.packageName().startsWith("com.ffffff.miner.menu");
            if (!isUi) {
                continue;
            }
            for (String imported : file.imports()) {
                if (imported.startsWith("com.ffffff.miner.param")
                        || imported.startsWith("com.ffffff.miner.js")
                        || imported.startsWith("com.ffffff.miner.oast")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(), "UI depends on an engine:\n" + String.join("\n", violations));
    }

    @Test
    @DisplayName("engines never import the UI, the menu or the store")
    void enginesDoNotDependOnPresentation() throws IOException {
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            boolean isEngine = file.packageName().startsWith("com.ffffff.miner.param")
                    || file.packageName().startsWith("com.ffffff.miner.js")
                    || file.packageName().startsWith("com.ffffff.miner.passive");
            if (!isEngine) {
                continue;
            }
            for (String imported : file.imports()) {
                if (imported.startsWith("com.ffffff.miner.ui")
                        || imported.startsWith("com.ffffff.miner.menu")) {
                    violations.add(file.path() + " imports " + imported);
                }
                // LiveEvidenceRef is the one store type engines legitimately construct.
                if (imported.startsWith("com.ffffff.miner.store")
                        && !imported.endsWith("LiveEvidenceRef")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "engine depends on presentation or storage:\n" + String.join("\n", violations));
    }

    @Test
    @DisplayName("core depends only on Montoya and the JDK")
    void coreIsFoundational() throws IOException {
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            if (!file.packageName().equals("com.ffffff.miner.core")) {
                continue;
            }
            for (String imported : file.imports()) {
                if (!imported.startsWith("com.ffffff.miner")) {
                    continue;
                }
                boolean allowed = imported.startsWith("com.ffffff.miner.core")
                        || imported.equals("com.ffffff.miner.Branding")
                        // The logging and task packages are foundational too, and core
                        // needs them for diagnostics and cancellation.
                        || imported.startsWith("com.ffffff.miner.logging")
                        || imported.startsWith("com.ffffff.miner.task")
                        || imported.startsWith("com.ffffff.miner.config");
                if (!allowed) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(), "core reaches upward:\n" + String.join("\n", violations));
    }

    @Test
    @DisplayName("nothing imports jackson, guava or commons - Burp ships its own")
    void noShadowedLibraries() throws IOException {
        // Burp has unversionable copies of these on the parent classloader; importing one
        // means we might silently bind to Burp's.
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            for (String imported : file.imports()) {
                if (imported.startsWith("com.fasterxml.jackson")
                        || imported.startsWith("com.google.common")
                        || imported.startsWith("org.apache.commons")
                        || imported.startsWith("org.jsoup")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "imports a library Burp also ships:\n" + String.join("\n", violations));
    }

    @Test
    @DisplayName("regex goes through the engine abstraction, not java.util.regex directly")
    void regexUsesTheAbstraction() throws IOException {
        // Direct java.util.regex over a hostile multi-megabyte bundle is the catastrophic
        // backtracking risk the whole RE2 decision exists to avoid.
        List<String> allowed = List.of(
                "DefaultRegexEngine.java",  // the abstraction itself
                "PatternSet.java",          // uses Pattern.quote to build literals
                "SecretCatalog.java",       // Pattern.quote only
                "CloudUrlAnalyzer.java",    // Pattern.quote only
                "GraphQlQueries.java",      // small, bounded error messages
                "EndpointFilter.java",      // short candidate strings
                "SafePaths.java",           // short path segments
                "ArchitectureTest.java");

        List<String> violations = new ArrayList<>();
        try (Stream<Path> stream = Files.walk(SOURCE_ROOT)) {
            for (Path path : stream.filter(p -> p.toString().endsWith(".java")).toList()) {
                String name = path.getFileName().toString();
                if (allowed.contains(name)) {
                    continue;
                }
                String text = Files.readString(path, StandardCharsets.UTF_8);
                if (text.contains("java.util.regex.Pattern.compile")
                        || text.contains("import java.util.regex.Pattern;")) {
                    violations.add(path.toString());
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "uses java.util.regex directly:\n" + String.join("\n", violations));
    }

    @Test
    @DisplayName("no Montoya static factory runs in a static initialiser")
    void noFactoryCallsInStaticInitialisers() throws IOException {
        // ObjectFactoryLocator.FACTORY is null until Burp populates it at load, so a
        // static-initialiser call NPEs before the extension can report anything.
        List<String> risky = List.of(
                "HttpRequest.httpRequest", "HttpService.httpService", "ByteArray.byteArray",
                "JsonNode.jsonNode", "AuditIssue.auditIssue", "HttpHeader.httpHeader");

        List<String> violations = new ArrayList<>();
        try (Stream<Path> stream = Files.walk(SOURCE_ROOT)) {
            for (Path path : stream.filter(p -> p.toString().endsWith(".java")).toList()) {
                String text = Files.readString(path, StandardCharsets.UTF_8);
                for (String line : text.split("\n")) {
                    String trimmed = line.trim();
                    if (!trimmed.startsWith("private static final")
                            && !trimmed.startsWith("static final")
                            && !trimmed.startsWith("public static final")) {
                        continue;
                    }
                    for (String call : risky) {
                        if (trimmed.contains(call)) {
                            violations.add(path + ": " + trimmed);
                        }
                    }
                }
            }
        }
        assertTrue(violations.isEmpty(),
                "Montoya factory called from a static field initialiser:\n"
                        + String.join("\n", violations));
    }

    @Test
    @DisplayName("every source file carries a package declaration")
    void everyFileIsPackaged() throws IOException {
        for (SourceFile file : sources()) {
            assertTrue(file.packageName().startsWith("com.ffffff.miner"),
                    file.path() + " has package '" + file.packageName() + "'");
        }
    }
}
