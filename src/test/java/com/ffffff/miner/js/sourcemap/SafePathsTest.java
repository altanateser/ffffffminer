package com.ffffff.miner.js.sourcemap;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The security test for the one component that writes attacker-controlled paths to disk.
 */
class SafePathsTest {

    @TempDir
    Path root;

    private String clean(String input) {
        return SafePaths.sanitiseRelative(input, SafePaths.TraversalPolicy.REJECT);
    }

    @Test
    @DisplayName("traversal is rejected, not silently collapsed")
    void traversalRejected() {
        // Collapsing turns a detectable attack into a silent one, and makes any
        // normalisation quirk an escape.
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("../../../../etc/passwd"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("src/../../secrets"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("a/b/../../../c"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("webpack:///../../etc/shadow"));
    }

    @Test
    @DisplayName("double-encoded separators are rejected")
    void doubleEncodingRejected() {
        // Decoding until stable is how these get through; we decode once and refuse
        // anything still encoded.
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("a/%252e%252e/b"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("a%252fb"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("x/%255c/y"));
    }

    @Test
    @DisplayName("single-encoded traversal is decoded and then rejected")
    void singleEncodedTraversalRejected() {
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("a/%2e%2e/%2e%2e/etc/passwd"));
    }

    @Test
    @DisplayName("absolute, drive-letter and UNC forms are neutralised")
    void absoluteFormsNeutralised() {
        assertEquals("etc/passwd", clean("/etc/passwd"));
        assertEquals("Windows/System32/x", clean("C:\\Windows\\System32\\x"));
        assertEquals("home/user/f", clean("~/home/user/f"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("//server/share/x"));
    }

    @Test
    @DisplayName("webpack schemes are stripped, including the node_modules alias")
    void webpackSchemes() {
        assertEquals("src/app.js", clean("webpack:///./src/app.js"));
        assertEquals("src/app.js", clean("webpack://./src/app.js"));
        assertEquals("node_modules/lodash/index.js", clean("webpack://~/lodash/index.js"));
        assertEquals("src/main.ts", clean("ng:///src/main.ts"));
        assertEquals("src/x.js", clean("vite://src/x.js"));
        assertEquals("src/y.js", clean("file:///src/y.js"));
        // A package label before /./ is webpack naming the compilation unit.
        assertEquals("src/z.js", clean("webpack://my-app/./src/z.js"));
    }

    @Test
    @DisplayName("Windows reserved names are prefixed")
    void windowsReservedNames() {
        assertEquals("_con.js", clean("con.js"));
        assertEquals("_NUL", clean("NUL"));
        assertEquals("src/_aux.txt", clean("src/aux.txt"));
        assertEquals("console.js", clean("console.js"), "only exact reserved names");
    }

    @Test
    @DisplayName("trailing dots and spaces are stripped, since Windows strips them silently")
    void trailingDotsAndSpaces() {
        // If we kept them, the containment check would run against a name the filesystem
        // then quietly changes.
        assertEquals("file", clean("file. ."));
        assertEquals("a/b", clean("a/b   "));
        assertFalse(clean("x.  ").endsWith(" "));
    }

    @Test
    @DisplayName("control characters and illegal filename characters are removed")
    void illegalCharacters() {
        assertFalse(clean("a\u0001b/c").contains("\u0001"));
        assertEquals("a_b", clean("a<b"));
        assertEquals("a_b", clean("a|b"));
        assertThrows(SafePaths.UnsafePathException.class, () -> clean("a\0b"));
    }

    @Test
    @DisplayName("over-long segments are truncated but stay unique")
    void longSegmentsTruncated() {
        String longName = "x".repeat(5000) + ".js";
        String cleaned = clean(longName);
        assertTrue(cleaned.length() < 250, "length " + cleaned.length());

        // Two different long names must not collide into one file.
        String other = "y".repeat(5000) + ".js";
        assertFalse(clean(other).equals(cleaned));
    }

    @Test
    @DisplayName("an empty or dot-only path becomes a usable name")
    void emptyPaths() {
        assertEquals("index", clean(""));
        assertEquals("index", clean("   "));
        assertEquals("index", clean("./"));
        assertEquals("index", clean(null));
    }

    @Test
    @DisplayName("ordinary paths pass through unchanged")
    void ordinaryPathsUnchanged() {
        assertEquals("src/components/Button.tsx", clean("src/components/Button.tsx"));
        assertEquals("node_modules/@scope/pkg/index.js", clean("node_modules/@scope/pkg/index.js"));
    }

    @Test
    @DisplayName("resolved files always land inside the output directory")
    void resolvedPathsAreContained() throws Exception {
        String[] hostile = {
                "src/app.js", "webpack:///./src/a.js", "/etc/passwd",
                "C:\\Windows\\x", "a/b/c.js", "con.js", "x".repeat(300) + ".js"};

        for (String input : hostile) {
            Path resolved = SafePaths.resolveSecure(root, input, SafePaths.TraversalPolicy.REJECT);
            assertTrue(resolved.normalize().startsWith(root.toRealPath()),
                    input + " resolved to " + resolved);
        }
    }

    @Test
    @DisplayName("writing through a symlink is refused")
    void symlinkRefused() throws Exception {
        // startsWith compares logical paths, so a planted symlink would pass it while
        // actually writing somewhere else entirely.
        Path outside = Files.createTempDirectory("outside");
        Path link = root.resolve("escape");
        try {
            Files.createSymbolicLink(link, outside);
        } catch (UnsupportedOperationException | java.io.IOException e) {
            return; // filesystem does not support symlinks; nothing to assert
        }

        assertThrows(SafePaths.UnsafePathException.class,
                () -> SafePaths.resolveSecure(root, "escape/evil.js", SafePaths.TraversalPolicy.REJECT));
    }

    @Test
    @DisplayName("SANITISE policy keeps the file instead of refusing it")
    void sanitisePolicy() {
        String cleaned = SafePaths.sanitiseRelative("../../etc/passwd", SafePaths.TraversalPolicy.SANITISE);
        assertTrue(cleaned.startsWith("__parent__"), cleaned);
        assertFalse(cleaned.contains(".."), cleaned);
    }

    @Test
    @DisplayName("fuzzing never produces a path outside the root and never crashes unexpectedly")
    void fuzz() throws Exception {
        // The point is not that every input is accepted - many should be refused - but
        // that the only two outcomes are "safely inside the root" or "explicitly refused".
        Random random = new Random(20260729L);
        String[] fragments = {
                "..", ".", "/", "\\", "~", "%2e", "%2f", "%252e", "\0", "con", "nul",
                "a", "b.js", "src", "node_modules", "webpack://", "file://", "C:",
                "  ", "...", "<", ">", ":", "|", "?", "*", "\u0001", "ü", "x".repeat(300)};

        Path realRoot = root.toRealPath();
        for (int i = 0; i < 4000; i++) {
            StringBuilder input = new StringBuilder();
            int parts = random.nextInt(8);
            for (int j = 0; j < parts; j++) {
                input.append(fragments[random.nextInt(fragments.length)]);
                if (random.nextBoolean()) {
                    input.append('/');
                }
            }
            String candidate = input.toString();
            try {
                Path resolved = SafePaths.resolveSecure(root, candidate, SafePaths.TraversalPolicy.REJECT);
                assertTrue(resolved.normalize().startsWith(realRoot),
                        "escaped the root with input: " + candidate + " -> " + resolved);
            } catch (SafePaths.UnsafePathException expected) {
                // Refusal is a correct outcome.
            }
        }
    }

    @Test
    @DisplayName("the SANITISE policy is also contained under fuzzing")
    void fuzzSanitisePolicy() throws Exception {
        Random random = new Random(99L);
        Path realRoot = root.toRealPath();
        String[] fragments = {"..", ".", "/", "%2e%2e", "a", "src", "~", "\\"};

        for (int i = 0; i < 2000; i++) {
            StringBuilder input = new StringBuilder();
            for (int j = 0; j < random.nextInt(10); j++) {
                input.append(fragments[random.nextInt(fragments.length)]).append('/');
            }
            try {
                Path resolved = SafePaths.resolveSecure(root, input.toString(),
                        SafePaths.TraversalPolicy.SANITISE);
                assertTrue(resolved.normalize().startsWith(realRoot),
                        "escaped with: " + input);
            } catch (SafePaths.UnsafePathException expected) {
                // Still allowed to refuse.
            }
        }
    }

    @Test
    @DisplayName("resolving does not throw on unusual but harmless input")
    void harmlessInputDoesNotThrow() {
        assertDoesNotThrow(() -> clean("ünïcödé/päth.js"));
        assertDoesNotThrow(() -> clean("a.b.c.d.e.js"));
        assertDoesNotThrow(() -> clean("__tests__/x.spec.ts"));
    }
}
