package com.ffffff.miner.param.wordlist;

import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class WordlistsTest {

    private Wordlists wordlists() {
        return new Wordlists(new MinerLog(null, 200).tagged("test"));
    }

    @Test
    @DisplayName("every bundled wordlist is actually present in the jar")
    void bundledListsArePackaged() {
        // A missing resource would make a scan silently test nothing, which looks exactly
        // like a target with no hidden parameters.
        Wordlists w = wordlists();
        for (Wordlists.Bundled list : Wordlists.Bundled.values()) {
            assertFalse(w.load(list).isEmpty(), list + " is missing or empty");
        }
    }

    @Test
    @DisplayName("the parameter and header lists are the expected size")
    void listSizes() {
        Wordlists w = wordlists();
        assertTrue(w.load(Wordlists.Bundled.PARAMS).size() > 6_000,
                "params: " + w.load(Wordlists.Bundled.PARAMS).size());
        assertTrue(w.load(Wordlists.Bundled.HEADERS).size() > 1_000,
                "headers: " + w.load(Wordlists.Bundled.HEADERS).size());
        assertTrue(w.load(Wordlists.Bundled.FUNCTIONS).size() > 1_000);
    }

    @Test
    @DisplayName("the lists contain the names you would expect")
    void listContents() {
        Wordlists w = wordlists();
        List<String> params = w.load(Wordlists.Bundled.PARAMS);
        assertTrue(params.contains("debug"), "params should contain 'debug'");
        assertTrue(params.contains("admin"), "params should contain 'admin'");

        assertTrue(w.load(Wordlists.Bundled.HEADERS).contains("x-forwarded-for"));
        assertTrue(w.boringHeaders().contains("host"), "host is a boring header");
        assertTrue(w.boringHeaders().contains("user-agent"));
    }

    @Test
    @DisplayName("lists are de-duplicated and lowercased")
    void listsAreNormalised() {
        List<String> params = wordlists().load(Wordlists.Bundled.PARAMS);
        assertEquals(params.size(), Set.copyOf(params).size(), "duplicate names waste requests");
        assertTrue(params.stream().noneMatch(p -> !p.equals(p.toLowerCase(java.util.Locale.ROOT))));
        assertTrue(params.stream().noneMatch(String::isBlank));
    }

    @Test
    @DisplayName("a second load is served from cache")
    void loadsAreCached() {
        Wordlists w = wordlists();
        assertTrue(w.load(Wordlists.Bundled.PARAMS) == w.load(Wordlists.Bundled.PARAMS),
                "repeated loads should return the same cached list");
    }

    @Test
    @DisplayName("a missing custom wordlist degrades rather than throwing")
    void missingCustomFile() {
        assertTrue(wordlists().loadFile(java.nio.file.Path.of("/nonexistent/nope.txt")).isEmpty());
    }
}
