package com.ffffff.spidey;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Enforces the one structural claim spidEy's whole testing story rests on.
 *
 * <p>The detection engine is testable in milliseconds, with no Burp running and no jar to
 * reload, for exactly one reason: it does not import Montoya. That property is worth a great
 * deal and costs nothing to keep — right up until someone needs "just one" request object
 * inside a matcher, at which point every rule change starts costing a Burp restart and the
 * advantage is gone for good. A comment in a design document does not prevent that; this does.
 *
 * <p>Scoped separately from the miner's own {@code ArchitectureTest} because that one walks
 * {@code com/ffffff/miner} and so has never covered any of this.
 */
class SpideyArchitectureTest {

    private static final Path SOURCE_ROOT = Path.of("src/main/java/com/ffffff/spidey");

    /**
     * The packages that must stay pure.
     *
     * <p>{@code adapter}, {@code persist}, {@code ui} and the context class are deliberately
     * absent: they are where Burp, the filesystem and Swing are supposed to live.
     *
     * <p>{@code llm} is included. It talks to the network, but never to Burp - it must not,
     * because routing prompts through Burp's HTTP API would subject them to the engagement's
     * upstream and SOCKS proxy settings and write every one into Burp's Logger.
     *
     * <p>{@code probe} is included, and that is the most valuable entry in the list. It holds
     * the safety policy - what may be sent, in which mode, to which host - and keeping it free
     * of Burp is what lets every one of those decisions be pinned down in a unit test rather
     * than discovered by pointing the tool at somebody's production system. {@code runner},
     * which does the actual sending, is deliberately not here.
     */
    private static final Set<String> PURE_PACKAGES =
            Set.of("model", "normalize", "skill", "rules", "score", "llm", "probe", "report", "live");

    private record SourceFile(Path path, String packageName, List<String> imports) {

        /** The segment after {@code com.ffffff.spidey}, or empty for the root package. */
        String area() {
            String prefix = "com.ffffff.spidey.";
            if (!packageName.startsWith(prefix)) {
                return "";
            }
            String rest = packageName.substring(prefix.length());
            int dot = rest.indexOf('.');
            return dot < 0 ? rest : rest.substring(0, dot);
        }

        boolean isPure() {
            return PURE_PACKAGES.contains(area());
        }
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
                        break;
                    }
                }
                files.add(new SourceFile(path, packageName, imports));
            }
        }
        return files;
    }

    @Test
    @DisplayName("the detection engine never imports Montoya")
    void engineIsBurpFree() throws IOException {
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            if (!file.isPure()) {
                continue;
            }
            for (String imported : file.imports()) {
                if (imported.startsWith("burp.api.montoya")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(),
                () -> "the engine must stay testable without Burp:\n  " + String.join("\n  ", violations));
    }

    @Test
    @DisplayName("the detection engine never imports Swing or AWT")
    void engineIsUiFree() throws IOException {
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            if (!file.isPure()) {
                continue;
            }
            for (String imported : file.imports()) {
                if (imported.startsWith("javax.swing") || imported.startsWith("java.awt")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(),
                () -> "detection logic must not reach into the UI:\n  " + String.join("\n  ", violations));
    }

    @Test
    @DisplayName("skill patterns go through RegexEngine, never java.util.regex")
    void regexUsesTheAbstraction() throws IOException {
        // Skill regexes are the single most hostile input in this codebase: authored by users,
        // pasted from writeups, and run against attacker-influenced bodies. RegexEngine gives
        // them RE2's linear-time guarantee. java.util.regex would give them catastrophic
        // backtracking that no watchdog can interrupt, because Matcher.find() never checks
        // Thread.interrupted().
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            for (String imported : file.imports()) {
                if (imported.startsWith("java.util.regex")) {
                    violations.add(file.path() + " imports " + imported);
                }
            }
        }
        assertTrue(violations.isEmpty(),
                () -> "use RegexEngine so user patterns cannot hang a worker:\n  "
                        + String.join("\n  ", violations));
    }

    @Test
    @DisplayName("no regex through String methods either - replaceAll is java.util.regex by another name")
    void noStringRegexShortcuts() throws IOException {
        // The import rule above cannot see these: replaceAll, replaceFirst and matches compile a
        // java.util.regex pattern internally without anything being imported.
        List<String> violations = new ArrayList<>();
        try (Stream<Path> stream = Files.walk(SOURCE_ROOT)) {
            for (Path path : stream.filter(p -> p.toString().endsWith(".java")).toList()) {
                String text = Files.readString(path, StandardCharsets.UTF_8);
                for (String call : List.of(".replaceAll(", ".replaceFirst(", ".matches(")) {
                    if (text.contains(call)) {
                        violations.add(path + " uses " + call);
                    }
                }
            }
        }
        assertTrue(violations.isEmpty(), () -> "use RegexEngine or plain code:\n  " + String.join("\n  ", violations));
    }

    @Test
    @DisplayName("only the adapter, persistence, context and UI touch Burp")
    void burpUseIsConfined() throws IOException {
        Set<String> allowed = Set.of("adapter", "persist", "ui", "runner", "");
        List<String> offenders = new ArrayList<>();
        for (SourceFile file : sources()) {
            boolean usesBurp = file.imports().stream().anyMatch(i -> i.startsWith("burp.api.montoya"));
            if (usesBurp && !allowed.contains(file.area())) {
                offenders.add(file.path().toString());
            }
        }
        assertTrue(offenders.isEmpty(),
                () -> "Burp must stay at the edges:\n  " + String.join("\n  ", offenders));
    }

    @Test
    @DisplayName("in the runner, only the Burp adapters import Montoya")
    void runnersStayBehindTheTransportSeam() throws IOException {
        // The runners decide what to send and the adapters send it. Keeping Montoya out of the
        // runners is what lets them be tested over real sockets - which is how the bug that
        // dropped the session from every attack request was finally caught.
        List<String> violations = new ArrayList<>();
        for (SourceFile file : sources()) {
            if (!file.area().equals("runner")) {
                continue;
            }
            String name = file.path().getFileName().toString();
            boolean usesBurp = file.imports().stream().anyMatch(i -> i.startsWith("burp.api.montoya"));
            if (usesBurp && !name.startsWith("Burp")) {
                violations.add(file.path().toString());
            }
        }
        assertTrue(violations.isEmpty(),
                () -> "route Burp access through BurpTransport/BurpScope:\n  " + String.join("\n  ", violations));
    }

    @Test
    @DisplayName("the pure packages actually exist and are being checked")
    void theRuleIsNotVacuous() throws IOException {
        // A layering test that silently stops matching any files is worse than no test: it
        // reports success forever. Assert the scan found the packages it claims to guard.
        List<SourceFile> all = sources();
        assertFalse(all.isEmpty(), "no spidEy sources found at " + SOURCE_ROOT);

        for (String pure : PURE_PACKAGES) {
            assertTrue(all.stream().anyMatch(f -> f.area().equals(pure)),
                    () -> "no files found in the '" + pure + "' package; has it been renamed?");
        }
        assertTrue(all.stream().anyMatch(f -> f.area().equals("adapter")),
                "the adapter package should exist and is where Montoya belongs");
        assertTrue(all.stream().anyMatch(f -> f.area().equals("runner")),
                "the runner package should exist and is where outbound requests belong");
    }
}
