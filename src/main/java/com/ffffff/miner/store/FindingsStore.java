package com.ffffff.miner.store;

import com.ffffff.miner.Branding;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.logging.MinerLog;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The in-memory authority for findings, and the implementation of {@link FindingSink}.
 *
 * <p>Deduplication happens here and nowhere else: a draft whose {@code dedupKey} is
 * already known merges into the existing finding rather than creating a second row.
 * Upstream js-miner had two separate dedup layers - a task-level cache and an
 * issue-text comparison - which is why it needed both and still produced duplicates.
 *
 * <p>Disk writes run on a single background thread. Scan threads never block on I/O, and
 * one writer means append ordering is well defined without locking the log.
 */
public final class FindingsStore implements FindingSink, AutoCloseable {

    /** Notified after a finding is added or changed. Always called off the EDT. */
    public interface Listener {
        void onAdded(Finding finding);

        void onUpdated(Finding finding);
    }

    private static final int MAX_EVIDENCE_PER_FINDING = 2_000;

    private final Map<String, Finding> byId = new LinkedHashMap<>();
    private final Map<String, String> idByKey = new LinkedHashMap<>();
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();

    private final Optional<FindingsRepository> repository;
    private final Optional<MessageStore> messages;
    private final MinerLog.Tagged log;
    private final ExecutorService io;
    private final AtomicBoolean closed = new AtomicBoolean(false);

    public FindingsStore(Optional<FindingsRepository> repository,
                         Optional<MessageStore> messages,
                         MinerLog.Tagged log) {
        this.repository = repository;
        this.messages = messages;
        this.log = log;
        this.io = Executors.newSingleThreadExecutor(r -> {
            Thread t = new Thread(r, Branding.THREAD_PREFIX + "store");
            t.setDaemon(true);
            return t;
        });
    }

    /** Reads persisted findings back into memory. Call once, during bootstrap. */
    public synchronized void loadPersisted() {
        if (repository.isEmpty()) {
            return;
        }
        Map<String, Map<String, Object>> records = repository.get().load();
        int restored = 0;
        for (Map.Entry<String, Map<String, Object>> entry : records.entrySet()) {
            try {
                Map<String, Object> record = entry.getValue();
                String id = entry.getKey();
                String url = String.valueOf(record.getOrDefault("url", ""));
                String host = String.valueOf(record.getOrDefault("host", ""));
                int port = (record.get("port") instanceof Number n) ? n.intValue() : 0;
                boolean secure = Boolean.TRUE.equals(record.get("secure"));

                var ref = messages
                        .<com.ffffff.miner.core.EvidenceRef>map(m ->
                                new PersistedEvidenceRef(m, id, url, host, port, secure))
                        .orElseGet(() -> com.ffffff.miner.core.EvidenceRef.none(url, host, port, secure));

                Finding finding = FindingRecord.fromMap(record, ref);
                byId.put(finding.id(), finding);
                idByKey.put(finding.dedupKey(), finding.id());
                restored++;
            } catch (RuntimeException e) {
                log.warn("skipping an unreadable stored finding (" + entry.getKey() + ")", e);
            }
        }
        log.info("restored " + restored + " finding(s) from disk");
    }

    @Override
    public Finding accept(FindingDraft draft) {
        Instant now = Instant.now();
        Finding finding;
        boolean isNew;
        boolean changed;

        synchronized (this) {
            String key = draft.dedupKey();
            String existingId = idByKey.get(key);
            if (existingId == null) {
                finding = Finding.from(draft, now);
                byId.put(finding.id(), finding);
                idByKey.put(key, finding.id());
                isNew = true;
                changed = true;
            } else {
                finding = byId.get(existingId);
                isNew = false;
                changed = finding.merge(draft, now, MAX_EVIDENCE_PER_FINDING);
            }
        }

        // Always persist a new finding. For a merge, persist only when something
        // actually changed - a scan re-observing the same thing a thousand times must
        // not produce a thousand log lines.
        if (isNew || changed) {
            persist(finding, draft);
        }
        notifyListeners(finding, isNew);
        return finding;
    }

    private void persist(Finding finding, FindingDraft draft) {
        if (repository.isEmpty() || closed.get()) {
            return;
        }
        // Extract bytes on the calling thread: the Burp object may not outlive the scan.
        byte[] request = draft.ref().requestBytes().orElse(null);
        byte[] response = draft.ref().responseBytes().orElse(null);

        try {
            io.execute(() -> {
                try {
                    if (messages.isPresent() && (request != null || response != null)) {
                        messages.get().write(finding.id(), request, response);
                    }
                    repository.get().appendUpsert(FindingRecord.toMap(finding));
                    maybeCompact();
                } catch (Exception e) {
                    log.warn("could not persist finding " + finding.id(), e);
                }
            });
        } catch (RejectedExecutionException e) {
            // Shutting down; the finding stays in memory for this session.
        }
    }

    private void maybeCompact() {
        FindingsRepository repo = repository.orElse(null);
        if (repo == null) {
            return;
        }
        List<Map<String, Object>> records;
        synchronized (this) {
            if (!repo.shouldCompact(byId.size())) {
                return;
            }
            records = new ArrayList<>(byId.size());
            for (Finding f : byId.values()) {
                records.add(FindingRecord.toMap(f));
            }
        }
        repo.compact(records);
        log.debug("compacted the findings store (" + records.size() + " findings)");
    }

    private void notifyListeners(Finding finding, boolean isNew) {
        for (Listener l : listeners) {
            try {
                if (isNew) {
                    l.onAdded(finding);
                } else {
                    l.onUpdated(finding);
                }
            } catch (RuntimeException e) {
                log.warn("a findings listener threw", e);
            }
        }
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    public synchronized List<Finding> all() {
        return new ArrayList<>(byId.values());
    }

    public synchronized Optional<Finding> byId(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    public synchronized int size() {
        return byId.size();
    }

    /** Removes every finding, from memory and from disk. */
    public void clear() {
        List<String> removed;
        synchronized (this) {
            removed = new ArrayList<>(byId.keySet());
            byId.clear();
            idByKey.clear();
        }
        if (repository.isPresent()) {
            io.execute(() -> {
                repository.get().compact(List.of());
                messages.ifPresent(m -> m.pruneExcept(java.util.Set.of()));
                log.info("cleared " + removed.size() + " finding(s)");
            });
        }
    }

    /** Flushes pending writes and compacts. Called during extension unload. */
    @Override
    public void close() {
        if (!closed.compareAndSet(false, true)) {
            return;
        }
        List<Map<String, Object>> records;
        synchronized (this) {
            records = new ArrayList<>(byId.size());
            for (Finding f : byId.values()) {
                records.add(FindingRecord.toMap(f));
            }
        }

        io.shutdown();
        try {
            // Bounded: Burp blocks its UI thread on unload, so a slow flush presents as
            // Burp hanging.
            if (!io.awaitTermination(5, TimeUnit.SECONDS)) {
                io.shutdownNow();
                log.warn("timed out flushing the findings store; some writes may be lost");
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            io.shutdownNow();
        }

        repository.ifPresent(repo -> {
            repo.compact(records);
            repo.close();
        });
    }
}
