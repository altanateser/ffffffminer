package com.ffffff.miner.js.sourcemap;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Turns an attacker-controlled path into a file inside a directory we control, or refuses.
 *
 * <p>The {@code sources} array of a source map is written by whoever built the bundle,
 * which on an engagement means whoever we are testing. Reconstructing source from it means
 * taking strings from a remote server and using them as filenames, so this is the one
 * component in the extension where hostile input reaches the filesystem.
 *
 * <p>Defence is layered rather than clever: strip the build-tool schemes, decode exactly
 * once and reject anything still encoded, refuse absolute and UNC forms, <b>reject</b>
 * rather than collapse {@code ..}, sanitise each segment for the filesystem, and finally
 * verify containment against the resolved real path while refusing to follow symlinks.
 *
 * <p>Collapsing {@code ..} rather than rejecting it is the classic mistake: it turns a
 * detectable attack into a silent one, and any normalisation quirk becomes an escape.
 */
public final class SafePaths {

    /** What to do about a {@code ..} segment. */
    public enum TraversalPolicy {
        /** Refuse the file and report it. The default. */
        REJECT,
        /** Rewrite the segment and keep going. */
        SANITISE
    }

    /** Thrown when a path cannot be made safe. */
    public static final class UnsafePathException extends RuntimeException {
        public UnsafePathException(String message) {
            super(message, null, false, false);
        }
    }

    /** Prefixes bundlers put in front of source paths. Stripped repeatedly until stable. */
    private static final String[] SCHEME_PREFIXES = {
            "webpack:///./", "webpack:///", "webpack://", "webpack-internal:///",
            "ng://", "rollup://", "vite://", "esbuild://", "turbopack://",
            "file:///", "file://", "sourceURL=", "meteor://", "parcel://"};

    private static final Set<String> WINDOWS_RESERVED = Set.of(
            "con", "prn", "aux", "nul",
            "com1", "com2", "com3", "com4", "com5", "com6", "com7", "com8", "com9",
            "lpt1", "lpt2", "lpt3", "lpt4", "lpt5", "lpt6", "lpt7", "lpt8", "lpt9");

    private static final int MAX_SEGMENT_BYTES = 200;
    private static final int MAX_TOTAL_LENGTH = 3000;

    private SafePaths() {
    }

    /**
     * Resolves an untrusted source path under {@code root}.
     *
     * @throws UnsafePathException if the path cannot be made safe
     */
    public static Path resolveSecure(Path root, String untrusted, TraversalPolicy policy) {
        String relative = sanitiseRelative(untrusted, policy);

        Path realRoot;
        try {
            realRoot = root.toRealPath();
        } catch (IOException e) {
            // The root does not exist yet; normalising the declared path is the best we
            // can do, and the caller creates directories under it afterwards.
            realRoot = root.toAbsolutePath().normalize();
        }

        Path candidate = realRoot.resolve(relative).normalize();
        if (!candidate.startsWith(realRoot)) {
            throw new UnsafePathException("resolved outside the output directory: " + untrusted);
        }
        refuseSymlinkedAncestors(realRoot, candidate);
        return candidate;
    }

    /** The path-cleaning half, exposed for testing without touching a filesystem. */
    static String sanitiseRelative(String untrusted, TraversalPolicy policy) {
        if (untrusted == null || untrusted.isBlank()) {
            return "index";
        }

        String value = untrusted.replace('\\', '/');

        // Checked before any normalisation: stripSchemes collapses repeated slashes, so
        // by the time it has run a UNC prefix is indistinguishable from an absolute path.
        // A \\server\share reference in a source map is not a source file, it is an
        // attempt to reach a network share.
        if (value.startsWith("//")) {
            throw new UnsafePathException("UNC path: " + untrusted);
        }

        value = stripSchemes(value);
        value = decodeOnce(value);

        if (value.indexOf('\0') >= 0) {
            throw new UnsafePathException("path contains a NUL byte");
        }
        if (value.startsWith("/") || value.startsWith("~")) {
            // Not an escape by itself, but an absolute path means the map is describing
            // a location on the build machine; anchor it under the root instead.
            value = value.replaceFirst("^[/~]+", "");
        }
        if (value.matches("^[A-Za-z]:.*")) {
            value = value.substring(2).replaceFirst("^/+", "");
        }
        List<String> segments = new ArrayList<>();
        for (String raw : value.split("/")) {
            if (raw.isEmpty() || raw.equals(".")) {
                continue;
            }
            if (raw.equals("..")) {
                if (policy == TraversalPolicy.REJECT) {
                    throw new UnsafePathException("path traversal segment in: " + untrusted);
                }
                segments.add("__parent__");
                continue;
            }
            segments.add(sanitiseSegment(raw));
        }

        if (segments.isEmpty()) {
            return "index";
        }

        String joined = String.join("/", segments);
        if (joined.length() > MAX_TOTAL_LENGTH) {
            // Keep the leaf, replace the middle with a digest so it stays unique.
            String leaf = segments.get(segments.size() - 1);
            joined = shortHash(joined) + "/" + leaf;
        }
        return joined;
    }

    /**
     * Removes bundler scheme prefixes, repeatedly, since they nest.
     *
     * <p>{@code webpack://~/lodash/index.js} means {@code node_modules/lodash/index.js} -
     * webpack's {@code ~} is an alias for node_modules, and leaving it would produce a
     * directory literally named {@code ~}.
     */
    static String stripSchemes(String input) {
        String value = input;
        // The ~ alias means node_modules only in webpack's own scheme. A bare "~/x" is a
        // home-relative path and mapping it to node_modules would invent a directory.
        boolean webpack = input.toLowerCase(Locale.ROOT).startsWith("webpack");
        boolean changed = true;
        while (changed) {
            changed = false;
            for (String prefix : SCHEME_PREFIXES) {
                if (value.regionMatches(true, 0, prefix, 0, prefix.length())) {
                    value = value.substring(prefix.length());
                    changed = true;
                }
            }
            if (webpack && value.startsWith("~/")) {
                value = "node_modules/" + value.substring(2);
                changed = true;
            }
            if (value.startsWith("./")) {
                value = value.substring(2);
                changed = true;
            }
        }
        // A leading package label before ./ is webpack naming the compilation unit.
        int marker = value.indexOf("/./");
        if (marker > 0 && marker < 40) {
            value = value.substring(marker + 3);
        }
        return value.replaceAll("/{2,}", "/");
    }

    /**
     * Decodes percent-escapes exactly once.
     *
     * <p>Once, not until stable: repeated decoding is how double-encoded traversal gets
     * through. If anything still looks encoded afterwards, that is deliberate and the
     * path is refused.
     */
    static String decodeOnce(String input) {
        String decoded;
        try {
            decoded = URLDecoder.decode(input, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            // Malformed escapes: keep the raw form, which the segment pass will clean.
            return input;
        }
        String lower = decoded.toLowerCase(Locale.ROOT);
        if (lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c")) {
            throw new UnsafePathException("double-encoded path separator in: " + input);
        }
        return decoded;
    }

    /** Makes one path segment safe on every filesystem we might be running on. */
    static String sanitiseSegment(String raw) {
        StringBuilder out = new StringBuilder(raw.length());
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < 0x20 || c == 0x7f) {
                continue;
            }
            // Illegal on Windows, and awkward everywhere.
            out.append(switch (c) {
                case '<', '>', ':', '"', '|', '?', '*' -> '_';
                default -> c;
            });
        }

        // Windows silently strips trailing dots and spaces, which would defeat the
        // containment check performed on the un-stripped name.
        String segment = out.toString();
        int end = segment.length();
        while (end > 0 && (segment.charAt(end - 1) == '.' || segment.charAt(end - 1) == ' ')) {
            end--;
        }
        segment = segment.substring(0, end);

        if (segment.isEmpty()) {
            return "_";
        }

        String base = segment;
        int dot = segment.lastIndexOf('.');
        if (dot > 0) {
            base = segment.substring(0, dot);
        }
        if (WINDOWS_RESERVED.contains(base.toLowerCase(Locale.ROOT))) {
            segment = "_" + segment;
        }

        if (segment.getBytes(StandardCharsets.UTF_8).length > MAX_SEGMENT_BYTES) {
            String extension = (dot > 0 && segment.length() - dot <= 12)
                    ? segment.substring(dot) : "";
            int keep = MAX_SEGMENT_BYTES - extension.length() - 10;
            segment = segment.substring(0, Math.max(1, Math.min(keep, segment.length())))
                    + "-" + shortHash(raw) + extension;
        }
        return segment;
    }

    /**
     * Refuses to write through an existing symlink.
     *
     * <p>{@code startsWith} compares logical paths, so a symlink planted inside the
     * output directory would pass it while actually writing elsewhere.
     */
    private static void refuseSymlinkedAncestors(Path root, Path candidate) {
        Path current = candidate.getParent();
        while (current != null && current.startsWith(root) && !current.equals(root)) {
            if (Files.isSymbolicLink(current)) {
                throw new UnsafePathException("refusing to write through a symlink: " + current);
            }
            current = current.getParent();
        }
    }

    private static String shortHash(String value) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-1")
                    .digest(value.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 4);
        } catch (NoSuchAlgorithmException e) {
            return Integer.toHexString(value.hashCode());
        }
    }
}
