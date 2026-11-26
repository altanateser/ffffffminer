package com.ffffff.miner.js.sourcemap;

import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.Urls;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Works out where a script's source map might live.
 *
 * <p>js-miner's entire strategy was {@code appendURLPath(jsUrl, ".map")} - so for
 * {@code /static/app.4f3a2b1c.js} it asked for {@code /static/app.4f3a2b1c.js.map} and
 * gave up. That misses the two places the answer is usually written down explicitly, and
 * every convention that is not exactly "append .map".
 *
 * <p>Candidates are ordered by how likely they are to be right, and the caller stops at
 * the first hit, so the common case costs one request.
 */
public final class SourceMapCandidates {

    /** Why a candidate was proposed. Reported on the finding so results can be judged. */
    public enum Origin {
        /** The {@code //# sourceMappingURL=} comment the bundler wrote into the file. */
        DECLARED_COMMENT,
        /** A {@code SourceMap:} or {@code X-SourceMap:} response header. */
        DECLARED_HEADER,
        /** The conventional {@code file.js.map}. */
        APPENDED,
        /** {@code app.4f3a2b1c.js} to {@code app.js.map} - the content hash removed. */
        DEHASHED,
        /** {@code app.min.js} to {@code app.js.map}. */
        UNMINIFIED,
        /** A sibling {@code maps/} or {@code sourcemaps/} directory. */
        MAP_DIRECTORY
    }

    /** One place to look. */
    public record Candidate(String url, Origin origin) {
    }

    private SourceMapCandidates() {
    }

    /**
     * Builds the candidate list for a script.
     *
     * @param scriptUrl     the script's URL
     * @param body          its content, read for the sourceMappingURL comment
     * @param declaredHeader value of a SourceMap or X-SourceMap header, or null
     * @param limit         maximum candidates to return
     */
    public static List<Candidate> forScript(String scriptUrl, ScanBody body,
                                            String declaredHeader, int limit) {
        Set<String> seen = new LinkedHashSet<>();
        List<Candidate> candidates = new ArrayList<>();

        // The two authoritative sources first: the bundler already recorded the answer,
        // and upstream ignored both.
        String declaredComment = declaredCommentIn(body);
        if (declaredComment != null && !declaredComment.startsWith("data:")) {
            add(candidates, seen, resolve(scriptUrl, declaredComment), Origin.DECLARED_COMMENT, limit);
        }
        if (declaredHeader != null && !declaredHeader.isBlank()) {
            add(candidates, seen, resolve(scriptUrl, declaredHeader.trim()), Origin.DECLARED_HEADER, limit);
        }

        String path = Urls.path(scriptUrl);
        int slash = path.lastIndexOf('/');
        String directory = (slash < 0) ? "/" : path.substring(0, slash + 1);
        String filename = (slash < 0) ? path : path.substring(slash + 1);
        String base = stripQuery(filename);

        add(candidates, seen, rebuild(scriptUrl, directory + base + ".map"), Origin.APPENDED, limit);

        // Content-hashed filenames are the norm with every modern bundler, and the map is
        // often published under the un-hashed name.
        String dehashed = removeContentHash(base);
        if (!dehashed.equals(base)) {
            add(candidates, seen, rebuild(scriptUrl, directory + dehashed + ".map"),
                    Origin.DEHASHED, limit);
        }

        if (base.endsWith(".min.js")) {
            String unminified = base.substring(0, base.length() - ".min.js".length()) + ".js";
            add(candidates, seen, rebuild(scriptUrl, directory + unminified + ".map"),
                    Origin.UNMINIFIED, limit);
            add(candidates, seen, rebuild(scriptUrl, directory + base.substring(
                    0, base.length() - ".min.js".length()) + ".min.js.map"),
                    Origin.UNMINIFIED, limit);
        }

        for (String mapDirectory : new String[]{"maps/", "sourcemaps/", ".maps/", "_maps/"}) {
            add(candidates, seen, rebuild(scriptUrl, directory + mapDirectory + base + ".map"),
                    Origin.MAP_DIRECTORY, limit);
        }
        return candidates;
    }

    private static void add(List<Candidate> candidates, Set<String> seen, String url,
                            Origin origin, int limit) {
        if (url == null || url.isBlank() || candidates.size() >= limit || !seen.add(url)) {
            return;
        }
        candidates.add(new Candidate(url, origin));
    }

    /**
     * Reads the {@code //# sourceMappingURL=} comment.
     *
     * <p>Searched from the end: the comment is conventionally the last line, and scanning
     * backwards over a multi-megabyte bundle finds it immediately instead of after a full
     * pass. A {@code sourceMappingURL} string can also appear in the middle of a bundle
     * that happens to contain another bundle.
     */
    static String declaredCommentIn(ScanBody body) {
        String text = body.text();
        int index = text.lastIndexOf("sourceMappingURL=");
        if (index < 0) {
            return null;
        }
        int start = index + "sourceMappingURL=".length();
        int end = start;
        while (end < text.length()) {
            char c = text.charAt(end);
            if (c == '\n' || c == '\r' || c == ' ' || c == '\t' || c == '"' || c == '\'') {
                break;
            }
            end++;
        }
        String value = text.substring(start, end).trim();
        // Bundlers close the comment with */ when it is a block comment.
        if (value.endsWith("*/")) {
            value = value.substring(0, value.length() - 2).trim();
        }
        return value.isEmpty() ? null : value;
    }

    /**
     * Strips a content hash from a filename.
     *
     * <p>Recognises the shapes bundlers actually emit: {@code app.4f3a2b1c.js},
     * {@code app-4f3a2b1c.js}, {@code app.4f3a2b1c.chunk.js}. Requires the segment to be
     * at least eight hex-ish characters so ordinary version numbers such as
     * {@code jquery.3.6.0.js} are left alone.
     */
    static String removeContentHash(String filename) {
        String result = filename.replaceAll(
                "([._-])[0-9a-fA-F]{8,32}(\\.chunk)?(\\.[a-z0-9]+)$", "$3");
        if (!result.equals(filename)) {
            return result;
        }
        // Also the [name].[hash].[ext] form where the hash is base36 rather than hex.
        return filename.replaceAll("([._-])[0-9a-z]{8,24}(\\.[a-z0-9]+)$", "$2");
    }

    private static String stripQuery(String filename) {
        int query = filename.indexOf('?');
        return (query < 0) ? filename : filename.substring(0, query);
    }

    /** Resolves a possibly-relative sourceMappingURL against the script URL. */
    static String resolve(String scriptUrl, String reference) {
        try {
            return URI.create(scriptUrl).resolve(reference).toString();
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** Rebuilds a URL with a new path, keeping scheme and authority. */
    private static String rebuild(String scriptUrl, String newPath) {
        try {
            URI uri = URI.create(scriptUrl);
            return new URI(uri.getScheme(), uri.getAuthority(), newPath, null, null).toString();
        } catch (RuntimeException | java.net.URISyntaxException e) {
            return null;
        }
    }
}
