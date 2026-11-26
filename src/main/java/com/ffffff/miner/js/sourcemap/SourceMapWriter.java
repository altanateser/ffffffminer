package com.ffffff.miner.js.sourcemap;

import com.ffffff.miner.logging.MinerLog;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

/**
 * Writes reconstructed source files to disk.
 *
 * <p>Every path goes through {@link SafePaths}. Writes are staged through a temp file in
 * the same directory and moved into place, so a crash never leaves a half-written source
 * file that looks complete.
 */
public final class SourceMapWriter {

    /** Caps for one reconstruction, so a hostile or merely enormous map cannot fill a disk. */
    public record Budget(int maxFiles, long maxTotalBytes, long maxFileBytes) {
        public static Budget defaults() {
            return new Budget(20_000, 1024L * 1024 * 1024, 32L * 1024 * 1024);
        }
    }

    /**
     * @param written    files actually written
     * @param skipped    entries with no content to write
     * @param refused    paths {@link SafePaths} would not allow
     * @param deduped    files already present with identical content
     * @param truncated  true if a budget stopped the run early
     */
    public record Summary(int written, int skipped, int refused, int deduped,
                          boolean truncated, Path root, List<String> refusedPaths) {

        public String describe() {
            StringBuilder out = new StringBuilder();
            out.append(written).append(" file(s) written");
            if (deduped > 0) {
                out.append(", ").append(deduped).append(" unchanged");
            }
            if (skipped > 0) {
                out.append(", ").append(skipped).append(" had no embedded content");
            }
            if (refused > 0) {
                out.append(", ").append(refused).append(" REFUSED as unsafe paths");
            }
            if (truncated) {
                out.append(" (stopped early: write budget reached)");
            }
            return out.toString();
        }
    }

    private final MinerLog.Tagged log;

    public SourceMapWriter(MinerLog.Tagged log) {
        this.log = log;
    }

    /**
     * Writes every source that carries its content.
     *
     * @param root   directory to write under; created if absent
     * @param rawMap the map itself, also written for re-parsing
     */
    public Summary write(SourceMapDocument document, Path root, String rawMap, Budget budget) {
        int written = 0;
        int skipped = 0;
        int refused = 0;
        int deduped = 0;
        long totalBytes = 0;
        boolean truncated = false;
        List<String> refusedPaths = new ArrayList<>();

        try {
            Files.createDirectories(root);
        } catch (IOException e) {
            log.error("could not create the output directory " + root, e);
            return new Summary(0, 0, 0, 0, false, root, refusedPaths);
        }

        // Keep the map itself: the analyst can re-parse it with other tooling.
        writeRaw(root.resolve("_raw").resolve("sourcemap.json"), rawMap);

        int count = Math.min(document.sources().size(), document.contents().size());
        for (int i = 0; i < count; i++) {
            String source = document.sources().get(i);
            String content = document.contents().get(i);

            if (content == null || content.isEmpty()) {
                skipped++;
                continue;
            }
            if (written >= budget.maxFiles() || totalBytes >= budget.maxTotalBytes()) {
                truncated = true;
                break;
            }
            byte[] bytes = content.getBytes(StandardCharsets.UTF_8);
            if (bytes.length > budget.maxFileBytes()) {
                skipped++;
                continue;
            }

            Path target;
            try {
                target = SafePaths.resolveSecure(root, source, SafePaths.TraversalPolicy.REJECT);
            } catch (SafePaths.UnsafePathException e) {
                refused++;
                if (refusedPaths.size() < 50) {
                    refusedPaths.add(source);
                }
                log.warn("refusing an unsafe source path: " + source + " (" + e.getMessage() + ")");
                continue;
            }

            try {
                if (isIdentical(target, bytes)) {
                    deduped++;
                    continue;
                }
                writeAtomically(uniqueTarget(target), bytes);
                written++;
                totalBytes += bytes.length;
            } catch (IOException e) {
                log.warn("could not write " + target, e);
                skipped++;
            }
        }

        Summary summary = new Summary(written, skipped, refused, deduped, truncated, root, refusedPaths);
        log.info("source map reconstruction: " + summary.describe() + " into " + root);
        return summary;
    }

    private void writeRaw(Path target, String content) {
        try {
            Files.createDirectories(target.getParent());
            writeAtomically(target, content.getBytes(StandardCharsets.UTF_8));
        } catch (IOException e) {
            log.debug("could not keep the raw map: " + e);
        }
    }

    /** Same content already on disk: re-dumping a site should not produce _1 _2 _3 copies. */
    private static boolean isIdentical(Path target, byte[] bytes) throws IOException {
        if (!Files.isRegularFile(target)) {
            return false;
        }
        if (Files.size(target) != bytes.length) {
            return false;
        }
        return java.util.Arrays.equals(Files.readAllBytes(target), bytes);
    }

    /** Finds a free name when a different file already occupies the target. */
    private static Path uniqueTarget(Path target) throws IOException {
        if (!Files.exists(target)) {
            return target;
        }
        String name = target.getFileName().toString();
        int dot = name.lastIndexOf('.');
        String base = (dot > 0) ? name.substring(0, dot) : name;
        String extension = (dot > 0) ? name.substring(dot) : "";

        for (int i = 1; i <= 1000; i++) {
            Path candidate = target.resolveSibling(base + "_" + i + extension);
            if (!Files.exists(candidate)) {
                return candidate;
            }
        }
        String digest = shortDigest(target.toString() + System.nanoTime());
        return target.resolveSibling(base + "_" + digest + extension);
    }

    /**
     * Writes via a temp file in the same directory, then moves into place.
     *
     * <p>Same directory matters: a move across filesystems is a copy, and loses atomicity.
     */
    private static void writeAtomically(Path target, byte[] bytes) throws IOException {
        Files.createDirectories(target.getParent());
        Path temp = target.resolveSibling(target.getFileName() + ".part-" + UUID.randomUUID());
        try {
            Files.write(temp, bytes);
            try {
                Files.move(temp, target, StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (java.nio.file.AtomicMoveNotSupportedException e) {
                Files.move(temp, target, StandardCopyOption.REPLACE_EXISTING);
            }
        } finally {
            Files.deleteIfExists(temp);
        }
    }

    private static String shortDigest(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-1")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 4);
        } catch (Exception e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}
