package com.ffffff.miner.js.domains;

import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PublicSuffixListTest {

    private static final PublicSuffixList PSL =
            PublicSuffixList.load(new MinerLog(null, 200).tagged("test"));

    @Test
    @DisplayName("the list is bundled in the jar")
    void listIsPackaged() {
        assertTrue(PSL.isLoaded(), "a missing PSL silently degrades domain grouping");
    }

    @Test
    @DisplayName("multi-label suffixes resolve correctly - the js-miner bug")
    void multiLabelSuffixes() {
        // Upstream's [a-z0-9]+.[a-z0-9]+$ gave "co.uk" as the root domain, so the
        // subdomain pattern became ([a-z-0-9]+[.])+co.uk and matched every unrelated UK
        // domain in the file.
        assertEquals("example.co.uk", PSL.registrableDomain("app.example.co.uk"));
        assertEquals("example.co.uk", PSL.registrableDomain("example.co.uk"));
        assertEquals("co.uk", PSL.publicSuffixOf("app.example.co.uk"));

        assertEquals("example.com.au", PSL.registrableDomain("www.example.com.au"));
        assertEquals("example.co.jp", PSL.registrableDomain("a.b.example.co.jp"));
        assertEquals("example.gov.uk", PSL.registrableDomain("secure.example.gov.uk"));
    }

    @Test
    @DisplayName("ordinary two-label domains still work")
    void simpleDomains() {
        assertEquals("example.com", PSL.registrableDomain("example.com"));
        assertEquals("example.com", PSL.registrableDomain("www.example.com"));
        assertEquals("example.com", PSL.registrableDomain("a.b.c.example.com"));
        assertEquals("com", PSL.publicSuffixOf("example.com"));
    }

    @Test
    @DisplayName("hosting suffixes stay registrable, since the private section is excluded")
    void privateSectionExcluded() {
        // github.io is in the PSL's PRIVATE section. Treating it as a public suffix would
        // mean victim.github.io has no registrable domain, when that is exactly the unit
        // we want to group by.
        assertEquals("github.io", PSL.registrableDomain("victim.github.io"));
        assertEquals("io", PSL.publicSuffixOf("github.io"));
    }

    @Test
    @DisplayName("normalisation handles case, trailing dots and ports")
    void normalisation() {
        assertEquals("example.com", PSL.registrableDomain("WWW.EXAMPLE.COM"));
        assertEquals("example.com", PSL.registrableDomain("www.example.com."));
        assertEquals("example.com", PSL.registrableDomain("www.example.com:8443"));
        assertEquals("", PSL.registrableDomain(""));
        assertEquals("", PSL.registrableDomain(null));
    }

    @Test
    @DisplayName("subdomain matching requires a label boundary")
    void labelBoundaryRequired() {
        // js-miner used endsWith, so "notexample.com" counted as a subdomain of
        // "example.com".
        assertTrue(PublicSuffixList.isSubdomainOf("api.example.com", "example.com"));
        assertTrue(PublicSuffixList.isSubdomainOf("example.com", "example.com"));
        assertFalse(PublicSuffixList.isSubdomainOf("notexample.com", "example.com"));
        assertFalse(PublicSuffixList.isSubdomainOf("example.com.evil.net", "example.com"));
        assertFalse(PublicSuffixList.isSubdomainOf("", "example.com"));
    }

    @Test
    @DisplayName("an unknown TLD falls back to the last label")
    void unknownTld() {
        assertEquals("example.invalidtldxyz", PSL.registrableDomain("a.example.invalidtldxyz"));
    }

    @Test
    @DisplayName("a bare public suffix has no registrable domain above it")
    void barePublicSuffix() {
        assertEquals("co.uk", PSL.registrableDomain("co.uk"));
        assertEquals("com", PSL.registrableDomain("com"));
    }

    @Test
    @DisplayName("wildcard and exception rules are honoured")
    void wildcardRules() {
        // *.ck with the !www.ck exception is the canonical PSL test case.
        assertEquals("www.ck", PSL.registrableDomain("www.ck"));
    }
}
