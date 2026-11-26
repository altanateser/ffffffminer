package com.ffffff.miner.store;

import com.ffffff.miner.core.AtomicFiles;
import com.ffffff.miner.core.Json;
import com.ffffff.miner.logging.MinerLog;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Durable storage for findings: a compacted snapshot plus an append-only log of changes
 * since that snapshot.
 *
 * <p>Why not just rewrite one JSON file? Findings arrive continuously from many threads.
 * Rewriting the whole array per finding is quadratic, and worse, it leaves a window where
 * a crash truncates everything. Appending one line per change is constant-cost, and a
 * crash costs at most the final partial line.
 *
 * <p>Recovery is deliberately forgiving: a corrupt trailing line (the signature of a
 * crash mid-append) is dropped with a warning rather than failing the load. On
 * Community, where Burp cannot save projects at all, this store is the only record that
 * survives a restart, so refusing to load it would mean losing real work.
 */
public final class FindingsRepository {

    private static final int SCHEMA_VERSION = 1;
    private static final String OP_UPSERT = "u";
    private static final String OP_DELETE = "d";

    private final Path directory;
    private final Path snapshotFile;
    private final Path logFile;
    private final MinerLog.Tagged log;

    private BufferedWriter writer;
    private int logLines;

    public FindingsRepository(Path directory, MinerLog.Tagged log) {
        this.directory = directory;
        this.snapshotFile = directory.resolve("findings.snapshot.json");
        this.logFile = directory.resolve("findings.jsonl");
        this.log = log;
    }

    /**
     * Reads the snapshot then replays the log over it.
     *
     * @return records keyed by finding id, in insertion order
     */
    public synchronized Map<String, Map<String, Object>> load() {
        Map<String, Map<String, Object>> byId = new LinkedHashMap<>();
        readSnapshot(byId);
        logLines = replayLog(byId);
        return byId;
    }

    @SuppressWarnings("unchecked")
    private void readSnapshot(Map<String, Map<String, Object>> into) {
        if (!Files.isRegularFile(snapshotFile)) {
            return;
        }
        try {
            Map<String, Object> document = Json.readObject(Files.readString(snapshotFile, StandardCharsets.UTF_8));
            long schema = (document.get("schema") instanceof Number n) ? n.longValue() : SCHEMA_VERSION;
            if (schema > SCHEMA_VERSION) {
                log.warn("findings snapshot has schema v" + schema + " but this build understands v"
                        + SCHEMA_VERSION + "; loading it read-only would risk data loss, so it is skipped");
                return;
            }
            if (document.get("findings") instanceof List<?> list) {
                for (Object item : list) {
                    if (item instanceof Map<?, ?> record) {
                        Map<String, Object> m = (Map<String, Object>) record;
                        Object id = m.get("id");
                        if (id != null) {
                            into.put(id.toString(), m);
                        }
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            log.warn("could not read the findings snapshot; continuing with the log only", e);
        }
    }

    @SuppressWarnings("unchecked")
    private int replayLog(Map<String, Map<String, Object>> into) {
        if (!Files.isRegularFile(logFile)) {
            return 0;
        }
        int applied = 0;
        try {
            List<String> lines = Files.readAllLines(logFile, StandardCharsets.UTF_8);
            for (int i = 0; i < lines.size(); i++) {
                String line = lines.get(i).trim();
                if (line.isEmpty()) {
                    continue;
                }
                try {
                    Map<String, Object> op = Json.readObject(line);
                    String kind = String.valueOf(op.get("op"));
                    if (OP_DELETE.equals(kind)) {
                        into.remove(String.valueOf(op.get("id")));
                    } else if (op.get("f") instanceof Map<?, ?> record) {
                        Map<String, Object> m = (Map<String, Object>) record;
                        into.put(String.valueOf(m.get("id")), m);
                    }
                    applied++;
                } catch (RuntimeException e) {
                    if (i == lines.size() - 1) {
                        // Expected after a hard kill: the process died mid-append.
                        log.warn("findings log ends with a partial record; dropping it");
                    } else {
                        log.warn("skipping a corrupt record at line " + (i + 1) + " of the findings log");
                    }
                }
            }
        } catch (IOException e) {
            log.warn("could not read the findings log", e);
        }
        return applied;
    }

    /** Appends an upsert. Flushed immediately: a lost finding is worse than a slow write. */
    public synchronized void appendUpsert(Map<String, Object> record) {
        Map<String, Object> op = new LinkedHashMap<>();
        op.put("op", OP_UPSERT);
        op.put("f", record);
        append(op);
    }

    public synchronized void appendDelete(String id) {
        Map<String, Object> op = new LinkedHashMap<>();
        op.put("op", OP_DELETE);
        op.put("id", id);
        append(op);
    }

    private void append(Map<String, Object> op) {
        try {
            if (writer == null) {
                Files.createDirectories(directory);
                writer = Files.newBufferedWriter(logFile, StandardCharsets.UTF_8,
                        StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND);
            }
            writer.write(Json.writeCompact(op));
            writer.newLine();
            writer.flush();
            logLines++;
        } catch (IOException e) {
            log.error("could not append to the findings log; this finding will not survive a restart", e);
        }
    }

    /** True once the log has grown enough that a rewrite is cheaper than replaying it. */
    public synchronized boolean shouldCompact(int findingCount) {
        return logLines > Math.max(1000, findingCount * 5);
    }

    /**
     * Rewrites the snapshot and truncates the log.
     *
     * <p>Order matters: snapshot first, then truncate. A crash between the two leaves a
     * valid snapshot plus a superset log, and replay is idempotent because every record
     * carries its id.
     */
    public synchronized void compact(Collection<Map<String, Object>> records) {
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema", SCHEMA_VERSION);
        document.put("tool", "ffffffminer");
        document.put("findings", new ArrayList<>(records));

        try {
            Files.createDirectories(directory);
            AtomicFiles.writeString(snapshotFile, Json.write(document));
            closeWriter();
            Files.deleteIfExists(logFile);
            logLines = 0;
        } catch (IOException e) {
            log.error("could not compact the findings store", e);
        }
    }

    public synchronized void close() {
        closeWriter();
    }

    private void closeWriter() {
        if (writer == null) {
            return;
        }
        try {
            writer.flush();
            writer.close();
        } catch (IOException ignored) {
            // Nothing useful to do during shutdown.
        } finally {
            writer = null;
        }
    }
}
