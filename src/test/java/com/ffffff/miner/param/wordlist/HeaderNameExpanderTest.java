package com.ffffff.miner.param.wordlist;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HeaderNameExpanderTest {

    @Test
    @DisplayName("the x- prefix is toggled in both directions")
    void xPrefixBothWays() {
        // An application reading X-Original-Url may equally read Original-Url.
        List<String> expanded = HeaderNameExpander.expand(
                List.of("x-forwarded-for", "original-url"),
                HeaderNameExpander.Options.defaults(), Set.of());

        assertTrue(expanded.contains("x-forwarded-for"), expanded.toString());
        assertTrue(expanded.contains("forwarded-for"), "should strip the prefix: " + expanded);
        assertTrue(expanded.contains("original-url"), expanded.toString());
        assertTrue(expanded.contains("x-original-url"), "should add the prefix: " + expanded);
    }

    @Test
    @DisplayName("underscore spellings are generated only when asked")
    void underscoreVariants() {
        List<String> without = HeaderNameExpander.expand(List.of("x-real-ip"),
                HeaderNameExpander.Options.defaults(), Set.of());
        assertFalse(without.contains("x_real_ip"), without.toString());

        List<String> with = HeaderNameExpander.expand(List.of("x-real-ip"),
                new HeaderNameExpander.Options(true, false, false, true), Set.of());
        assertTrue(with.contains("x_real_ip"), with.toString());
    }

    @Test
    @DisplayName("boring headers are excluded")
    void exclusions() {
        List<String> expanded = HeaderNameExpander.expand(
                List.of("host", "x-custom"),
                HeaderNameExpander.Options.defaults(), Set.of("host"));
        assertFalse(expanded.contains("host"), expanded.toString());
        assertTrue(expanded.contains("x-custom"), expanded.toString());
    }

    @Test
    @DisplayName("Pascal-case does not capitalise after a percent sign")
    void pascalCasePreservesFormatSpecifiers() {
        // A name containing %s is a template some frameworks interpolate; uppercasing the
        // specifier changes what it does.
        assertEquals("X-Forwarded-For", HeaderNameExpander.toHyphenatedPascalCase("x-forwarded-for"));
        assertEquals("X-Real-%s", HeaderNameExpander.toHyphenatedPascalCase("x-real-%s"));
        assertEquals("Simple", HeaderNameExpander.toHyphenatedPascalCase("SIMPLE"));
    }

    @Test
    @DisplayName("names that are illegal in a header are dropped")
    void illegalNamesDropped() {
        List<String> expanded = HeaderNameExpander.expand(
                List.of("valid-name", "has space", "has:colon", "has\nnewline", "3leading-digit"),
                HeaderNameExpander.Options.defaults(), Set.of());

        assertTrue(expanded.contains("valid-name"));
        assertTrue(expanded.stream().noneMatch(n -> n.contains(" ")), expanded.toString());
        assertTrue(expanded.stream().noneMatch(n -> n.contains(":")), expanded.toString());
        assertTrue(expanded.stream().noneMatch(n -> n.contains("\n")), expanded.toString());
        // Some stacks silently drop headers starting with a digit, so testing them wastes
        // requests.
        assertTrue(expanded.stream().noneMatch(n -> n.startsWith("3")), expanded.toString());
    }

    @Test
    @DisplayName("expansion does not produce duplicates")
    void noDuplicates() {
        List<String> expanded = HeaderNameExpander.expand(
                List.of("x-test", "x-test", "test"),
                HeaderNameExpander.Options.all(), Set.of());
        assertEquals(expanded.size(), Set.copyOf(expanded).size(), expanded.toString());
    }

    @Test
    @DisplayName("full expansion multiplies the list, which bucketing makes affordable")
    void fullExpansionGrowsTheList() {
        List<String> expanded = HeaderNameExpander.expand(
                List.of("x-forwarded-for", "x-real-ip", "authorization"),
                HeaderNameExpander.Options.all(), Set.of());
        assertTrue(expanded.size() >= 9,
                "expected several variants per name, got " + expanded.size() + ": " + expanded);
    }
}
