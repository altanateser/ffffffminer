package com.ffffff.miner.store;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class FindingsStoreTest {

    @TempDir
    Path dir;

    private MinerLog.Tagged log() {
        return new MinerLog(null, 200).tagged("test");
    }

    private FindingsStore store() {
        return new FindingsStore(
                Optional.of(new FindingsRepository(dir, log())),
                Optional.of(new MessageStore(dir.resolve("messages"), 512 * 1024)),
                log());
    }

    private static EvidenceRef ref(String url) {
        return EvidenceRef.none(url, "example.com", 443, true);
    }

    private static FindingDraft draft(FindingType type, String url, String discriminator, String... evidence) {
        FindingDraft.Builder b = FindingDraft.of(type, ref(url)).discriminator(discriminator);
        for (String e : evidence) {
            b.evidence(Evidence.of(e));
        }
        return b.build();
    }

    @Test
    @DisplayName("the same finding reported twice merges instead of duplicating")
    void dedupMerges() {
        try (FindingsStore store = store()) {
            Finding first = store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "AKIA1"));
            Finding second = store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "AKIA1"));

            assertEquals(1, store.size());
            assertEquals(first.id(), second.id());
            assertEquals(2, first.occurrences());
            assertEquals(1, first.evidence().size(), "identical evidence must not be added twice");
        }
    }

    @Test
    @DisplayName("new evidence for a known finding is unioned in")
    void mergeUnionsEvidence() {
        try (FindingsStore store = store()) {
            store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "one"));
            Finding f = store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "one", "two"));

            assertEquals(1, store.size());
            assertEquals(List.of("one", "two"), f.evidence().stream().map(Evidence::value).toList());
        }
    }

    @Test
    @DisplayName("the query string is excluded from identity, so cachebusters do not multiply findings")
    void queryStringIsNotPartOfIdentity() {
        try (FindingsStore store = store()) {
            store.accept(draft(FindingType.SECRETS, "https://example.com/app.js?v=1", "", "x"));
            store.accept(draft(FindingType.SECRETS, "https://example.com/app.js?v=2", "", "x"));
            assertEquals(1, store.size());
        }
    }

    @Test
    @DisplayName("the discriminator keeps distinct findings on one URL apart")
    void discriminatorSeparates() {
        try (FindingsStore store = store()) {
            store.accept(draft(FindingType.SECRET_INPUT, "https://example.com/", "debug"));
            store.accept(draft(FindingType.SECRET_INPUT, "https://example.com/", "admin"));
            assertEquals(2, store.size());
        }
    }

    @Test
    @DisplayName("a merge upgrades severity and confidence but never downgrades them")
    void mergeUpgradesOnly() {
        try (FindingsStore store = store()) {
            store.accept(FindingDraft.of(FindingType.SECRETS, ref("https://example.com/a.js"))
                    .severity(Severity.LOW).confidence(Confidence.TENTATIVE).build());

            Finding f = store.accept(FindingDraft.of(FindingType.SECRETS, ref("https://example.com/a.js"))
                    .severity(Severity.HIGH).confidence(Confidence.CERTAIN).build());
            assertEquals(Severity.HIGH, f.severity());
            assertEquals(Confidence.CERTAIN, f.confidence());

            store.accept(FindingDraft.of(FindingType.SECRETS, ref("https://example.com/a.js"))
                    .severity(Severity.INFORMATION).confidence(Confidence.TENTATIVE).build());
            assertEquals(Severity.HIGH, f.severity(), "a weaker sighting must not downgrade");
            assertEquals(Confidence.CERTAIN, f.confidence());
        }
    }

    @Test
    @DisplayName("findings survive a restart - the M3 gate")
    void persistsAcrossRestart() {
        try (FindingsStore first = store()) {
            first.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "secret-value"));
            first.accept(draft(FindingType.API_ENDPOINTS, "https://example.com/b.js", "", "/api/users"));
        }

        try (FindingsStore reloaded = store()) {
            reloaded.loadPersisted();
            assertEquals(2, reloaded.size());

            Finding secrets = reloaded.all().stream()
                    .filter(f -> f.type() == FindingType.SECRETS).findFirst().orElseThrow();
            assertEquals("https://example.com/a.js", secrets.url());
            assertEquals(List.of("secret-value"), secrets.evidence().stream().map(Evidence::value).toList());
        }
    }

    @Test
    @DisplayName("a reloaded finding still merges with a fresh sighting")
    void reloadedFindingsKeepTheirIdentity() {
        try (FindingsStore first = store()) {
            first.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "tok", "v1"));
        }
        try (FindingsStore reloaded = store()) {
            reloaded.loadPersisted();
            reloaded.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "tok", "v1"));

            // If the dedup key were not reconstructed on load, this would be a second row.
            assertEquals(1, reloaded.size());
            assertEquals(2, reloaded.all().get(0).occurrences());
        }
    }

    @Test
    @DisplayName("triage state survives a restart")
    void triageStatePersists() {
        try (FindingsStore first = store()) {
            Finding f = first.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "x"));
            f.setFalsePositive(true);
            f.setNote("minified junk");
            // Re-report so the mutated state is written out.
            first.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "y"));
        }
        try (FindingsStore reloaded = store()) {
            reloaded.loadPersisted();
            Finding f = reloaded.all().get(0);
            assertTrue(f.isFalsePositive());
            assertEquals("minified junk", f.note());
        }
    }

    @Test
    @DisplayName("a log truncated mid-write loses one record, not the store")
    void recoversFromTruncatedLog() throws IOException {
        // Deliberately not closed: close() compacts, which would tidy away the very log
        // we want to damage. This is what a kill -9 leaves behind.
        FindingsStore first = store();
        first.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "one"));
        first.accept(draft(FindingType.SECRETS, "https://example.com/b.js", "", "two"));
        waitForWrites();

        // Simulate a kill -9 partway through an append.
        Path logFile = dir.resolve("findings.jsonl");
        assertTrue(Files.exists(logFile), "expected an append log");
        Files.writeString(logFile, "{\"op\":\"u\",\"f\":{\"id\":\"deadbe",
                StandardCharsets.UTF_8, StandardOpenOption.APPEND);

        FindingsStore reloaded = new FindingsStore(
                Optional.of(new FindingsRepository(dir, log())), Optional.empty(), log());
        reloaded.loadPersisted();
        assertEquals(2, reloaded.size(), "both complete records should survive");
    }

    @Test
    @DisplayName("request and response bytes are readable after a restart")
    void messageBytesPersist() {
        byte[] request = "GET /a.js HTTP/1.1\r\nHost: example.com\r\n\r\n".getBytes(StandardCharsets.UTF_8);
        byte[] response = "HTTP/1.1 200 OK\r\n\r\nvar apiKey='x';".getBytes(StandardCharsets.UTF_8);

        MessageStore messages = new MessageStore(dir.resolve("messages"), 512 * 1024);
        try (FindingsStore first = new FindingsStore(
                Optional.of(new FindingsRepository(dir, log())), Optional.of(messages), log())) {
            first.accept(FindingDraft.of(FindingType.SECRETS, bytesRef(request, response)).build());
        }

        try (FindingsStore reloaded = store()) {
            reloaded.loadPersisted();
            Finding f = reloaded.all().get(0);
            assertTrue(f.ref().live().isEmpty(), "no Burp object survives a restart");
            assertArrayEqualsOptional(request, f.ref().requestBytes());
            assertArrayEqualsOptional(response, f.ref().responseBytes());
        }
    }

    @Test
    @DisplayName("concurrent reports of the same finding produce exactly one row")
    void concurrentReportsDedup() throws Exception {
        try (FindingsStore store = store()) {
            int threads = 8;
            int each = 200;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch done = new CountDownLatch(threads);
            try {
                for (int i = 0; i < threads; i++) {
                    pool.submit(() -> {
                        for (int j = 0; j < each; j++) {
                            store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "same"));
                        }
                        done.countDown();
                    });
                }
                assertTrue(done.await(30, TimeUnit.SECONDS));
            } finally {
                pool.shutdownNow();
            }
            assertEquals(1, store.size());
            assertEquals(threads * each, store.all().get(0).occurrences());
        }
    }

    @Test
    @DisplayName("ids are stable across runs and distinct across findings")
    void idsAreStable() {
        FindingDraft a = draft(FindingType.SECRETS, "https://example.com/a.js", "");
        FindingDraft b = draft(FindingType.SECRETS, "https://example.com/b.js", "");
        assertEquals(Finding.from(a, java.time.Instant.EPOCH).id(),
                Finding.from(a, java.time.Instant.now()).id(), "id must depend only on identity");
        assertNotEquals(Finding.from(a, java.time.Instant.EPOCH).id(),
                Finding.from(b, java.time.Instant.EPOCH).id());
    }

    @Test
    @DisplayName("clear empties both memory and disk")
    void clearRemovesEverything() {
        try (FindingsStore store = store()) {
            store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "x"));
            store.clear();
            assertEquals(0, store.size());
        }
        try (FindingsStore reloaded = store()) {
            reloaded.loadPersisted();
            assertEquals(0, reloaded.size());
        }
    }

    @Test
    @DisplayName("works with no data directory at all, just without persistence")
    void worksWithoutPersistence() {
        try (FindingsStore store = new FindingsStore(Optional.empty(), Optional.empty(), log())) {
            store.accept(draft(FindingType.SECRETS, "https://example.com/a.js", "", "x"));
            assertEquals(1, store.size());
        }
        assertFalse(Files.exists(dir.resolve("findings.jsonl")));
    }

    /** The store persists on a background thread; give it a moment to land on disk. */
    private static void waitForWrites() {
        try {
            Thread.sleep(300);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static void assertArrayEqualsOptional(byte[] expected, Optional<byte[]> actual) {
        assertTrue(actual.isPresent(), "expected bytes to be present");
        assertEquals(new String(expected, StandardCharsets.UTF_8),
                new String(actual.get(), StandardCharsets.UTF_8));
    }

    private static EvidenceRef bytesRef(byte[] request, byte[] response) {
        return new EvidenceRef() {
            public Optional<burp.api.montoya.http.message.HttpRequestResponse> live() {
                return Optional.empty();
            }

            public Optional<byte[]> requestBytes() {
                return Optional.of(request);
            }

            public Optional<byte[]> responseBytes() {
                return Optional.of(response);
            }

            public String url() {
                return "https://example.com/a.js";
            }

            public String host() {
                return "example.com";
            }

            public int port() {
                return 443;
            }

            public boolean secure() {
                return true;
            }
        };
    }
}
