package com.ffffff.miner.param.wordlist;

import com.ffffff.miner.logging.MinerLog;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.GZIPInputStream;

/**
 * The bundled candidate-name lists.
 *
 * <p>Stored gzipped in the jar and decompressed on first use, then cached: the parameter
 * list alone is 6 500 names, and a scan may start from any of several lists, but a
 * session typically touches two or three. Loading all of them eagerly would cost startup
 * time for lists that are never read.
 *
 * <p>Copied verbatim from param-miner; see NOTICE.
 */
public final class Wordlists {

    /** A bundled list. */
    public enum Bundled {
        /** Curated parameter names - the default for query, body and cookie mining. */
        PARAMS("params"),
        /** HTTP header names - the default for header mining. */
        HEADERS("headers"),
        /** Header names excluded by default because every site has them. */
        BORING_HEADERS("boring_headers"),
        /** Names that commonly trip a WAF, and so need extra confirmation. */
        WAF_PARAMS("wafparams"),
        /** PHP function names; useful against PHP targets as a bonus list. */
        FUNCTIONS("functions");

        private final String resourceName;

        Bundled(String resourceName) {
            this.resourceName = resourceName;
        }

        String path() {
            return "/wordlists/" + resourceName + ".gz";
        }
    }

    private final Map<Bundled, List<String>> cache = new ConcurrentHashMap<>();
    private final MinerLog.Tagged log;

    public Wordlists(MinerLog.Tagged log) {
        this.log = log;
    }

    /** Loads a bundled list, or returns empty if the resource is missing from the jar. */
    public List<String> load(Bundled list) {
        return cache.computeIfAbsent(list, this::read);
    }

    /** The boring-header set, for exclusion filtering. */
    public Set<String> boringHeaders() {
        return new LinkedHashSet<>(load(Bundled.BORING_HEADERS));
    }

    /** Names that need a second confirmation before being reported. */
    public Set<String> wafParams() {
        return new LinkedHashSet<>(load(Bundled.WAF_PARAMS));
    }

    private List<String> read(Bundled list) {
        try (InputStream raw = Wordlists.class.getResourceAsStream(list.path())) {
            if (raw == null) {
                log.error("bundled wordlist " + list.path() + " is missing from the jar; "
                        + "scans using it will have nothing to test");
                return List.of();
            }
            try (GZIPInputStream gz = new GZIPInputStream(raw);
                 BufferedReader reader = new BufferedReader(
                         new InputStreamReader(gz, StandardCharsets.UTF_8))) {
                List<String> words = readLines(reader);
                log.debug("loaded " + words.size() + " name(s) from " + list.path());
                return words;
            }
        } catch (IOException | RuntimeException e) {
            log.error("could not read bundled wordlist " + list.path(), e);
            return List.of();
        }
    }

    /** Reads a user-supplied wordlist from disk. */
    public List<String> loadFile(Path file) {
        try (BufferedReader reader = Files.newBufferedReader(file, StandardCharsets.UTF_8)) {
            List<String> words = readLines(reader);
            log.info("loaded " + words.size() + " name(s) from " + file);
            return words;
        } catch (IOException | RuntimeException e) {
            log.error("could not read wordlist " + file, e);
            return List.of();
        }
    }

    private static List<String> readLines(BufferedReader reader) throws IOException {
        // LinkedHashSet: lists overlap, and testing a name twice is wasted requests.
        Set<String> unique = new LinkedHashSet<>();
        String line;
        while ((line = reader.readLine()) != null) {
            String word = line.trim();
            if (word.isEmpty() || word.startsWith("#")) {
                continue;
            }
            unique.add(word.toLowerCase(Locale.ROOT));
        }
        return new ArrayList<>(unique);
    }
}
