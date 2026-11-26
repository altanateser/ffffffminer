package com.ffffff.miner.store;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Optional;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

/**
 * Stores the request/response bytes behind a finding, gzipped, one file per finding.
 *
 * <p>Kept out of the findings log deliberately. Inlining message bodies would make every
 * append proportional to body size, and a few thousand findings against multi-megabyte
 * JavaScript bundles would produce a log measured in gigabytes.
 *
 * <p>File format: gzip of {@code [4-byte big-endian request length][request][response]}.
 */
public final class MessageStore {

    private final Path directory;
    private final int maxBytes;

    public MessageStore(Path directory, int maxBytes) {
        this.directory = directory;
        this.maxBytes = maxBytes;
    }

    /**
     * Writes a message pair.
     *
     * @return false if the pair was too large and was not stored - the finding is still
     * valid, it just loses its viewer after a restart
     */
    public boolean write(String findingId, byte[] request, byte[] response) throws IOException {
        byte[] req = (request == null) ? new byte[0] : request;
        byte[] res = (response == null) ? new byte[0] : response;
        if (req.length + res.length > maxBytes) {
            return false;
        }
        Files.createDirectories(directory);
        Path target = fileFor(findingId);
        Path tmp = target.resolveSibling(target.getFileName() + ".part");

        try {
            try (OutputStream out = Files.newOutputStream(tmp);
                 GZIPOutputStream gz = new GZIPOutputStream(out)) {
                gz.write(ByteBuffer.allocate(4).putInt(req.length).array());
                gz.write(req);
                gz.write(res);
            }
            Files.move(tmp, target, java.nio.file.StandardCopyOption.REPLACE_EXISTING);
            return true;
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    public Optional<Pair> read(String findingId) {
        Path file = fileFor(findingId);
        if (!Files.isRegularFile(file)) {
            return Optional.empty();
        }
        try (InputStream in = Files.newInputStream(file);
             GZIPInputStream gz = new GZIPInputStream(in)) {
            byte[] all = readAll(gz);
            if (all.length < 4) {
                return Optional.empty();
            }
            int reqLen = ByteBuffer.wrap(all, 0, 4).getInt();
            if (reqLen < 0 || 4 + reqLen > all.length) {
                return Optional.empty();
            }
            byte[] req = new byte[reqLen];
            System.arraycopy(all, 4, req, 0, reqLen);
            byte[] res = new byte[all.length - 4 - reqLen];
            System.arraycopy(all, 4 + reqLen, res, 0, res.length);
            return Optional.of(new Pair(req, res));
        } catch (IOException | RuntimeException e) {
            // A truncated file from a crash mid-write is not worth failing a load over.
            return Optional.empty();
        }
    }

    public void delete(String findingId) {
        try {
            Files.deleteIfExists(fileFor(findingId));
        } catch (IOException ignored) {
            // Best effort.
        }
    }

    /** Removes stored messages for findings that no longer exist. */
    public int pruneExcept(java.util.Set<String> keepIds) {
        if (!Files.isDirectory(directory)) {
            return 0;
        }
        int removed = 0;
        try (var stream = Files.list(directory)) {
            for (Path p : stream.toList()) {
                String name = p.getFileName().toString();
                if (!name.endsWith(".msg")) {
                    continue;
                }
                String id = name.substring(0, name.length() - 4);
                if (!keepIds.contains(id)) {
                    Files.deleteIfExists(p);
                    removed++;
                }
            }
        } catch (IOException ignored) {
            // Best effort.
        }
        return removed;
    }

    private Path fileFor(String findingId) {
        // Ids are hex from a SHA-256 prefix, so they are always filesystem-safe.
        return directory.resolve(findingId + ".msg");
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream(8192);
        byte[] buffer = new byte[8192];
        int read;
        while ((read = in.read(buffer)) != -1) {
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    /** A stored request/response pair. */
    public record Pair(byte[] request, byte[] response) {
    }
}
