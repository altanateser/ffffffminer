package com.ffffff.miner.js.sourcemap;

import com.ffffff.miner.core.Json;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * A parsed source map.
 *
 * <p>Handles the two shapes js-miner did not: <b>index maps</b>, where the real content
 * lives in a {@code sections} array of nested maps, and {@code sourceRoot}, which
 * prefixes every source path and without which reconstructed files land at the wrong
 * depth.
 *
 * @param sources        declared source paths, already sourceRoot-prefixed
 * @param contents       source text, index-aligned with {@code sources}; entries may be null
 * @param version        the map's declared version
 * @param file           the generated file the map describes, if declared
 * @param sectionCount   how many sections an index map contained; 0 for a plain map
 */
public record SourceMapDocument(List<String> sources,
                                List<String> contents,
                                long version,
                                String file,
                                int sectionCount) {

    public SourceMapDocument {
        sources = List.copyOf(sources);
        contents = new ArrayList<>(contents); // may contain nulls, so no List.copyOf
    }

    public boolean isEmpty() {
        return sources.isEmpty();
    }

    /** How many sources actually carry their text, and so can be written out. */
    public int recoverableCount() {
        int count = 0;
        for (int i = 0; i < Math.min(sources.size(), contents.size()); i++) {
            String content = contents.get(i);
            if (content != null && !content.isEmpty()) {
                count++;
            }
        }
        return count;
    }

    /**
     * Parses a source map.
     *
     * <p>Validation is deliberately looser than js-miner's, which required the literal
     * substring {@code "sourcesContent"} before accepting a document. Maps built with
     * {@code sourcesContent} disabled are common, and while they cannot be turned back
     * into source, their {@code sources} array still discloses the entire internal
     * directory tree and every dependency - which is worth having.
     *
     * @return the document, or empty if this is not a usable source map
     */
    public static java.util.Optional<SourceMapDocument> parse(String json) {
        Map<String, Object> root;
        try {
            root = Json.readObject(json);
        } catch (RuntimeException e) {
            return java.util.Optional.empty();
        }
        if (root.isEmpty()) {
            return java.util.Optional.empty();
        }

        long version = (root.get("version") instanceof Number n) ? n.longValue() : 0;
        String file = String.valueOf(root.getOrDefault("file", ""));

        List<String> sources = new ArrayList<>();
        List<String> contents = new ArrayList<>();

        int sections = collect(root, sources, contents, 0);

        if (sources.isEmpty()) {
            return java.util.Optional.empty();
        }
        return java.util.Optional.of(
                new SourceMapDocument(sources, contents, version, file, sections));
    }

    /**
     * Collects sources from a map or, recursively, from an index map's sections.
     *
     * @return the number of sections encountered
     */
    private static int collect(Map<String, Object> node, List<String> sources,
                               List<String> contents, int depth) {
        if (depth > 8) {
            return 0;
        }
        int sections = 0;

        // An index map has no sources of its own; the content is inside sections[].map.
        if (node.get("sections") instanceof List<?> sectionList) {
            for (Object item : sectionList) {
                if (item instanceof Map<?, ?> section
                        && section.get("map") instanceof Map<?, ?> nested) {
                    sections++;
                    @SuppressWarnings("unchecked")
                    Map<String, Object> typed = (Map<String, Object>) nested;
                    sections += collect(typed, sources, contents, depth + 1);
                }
            }
            return sections;
        }

        String sourceRoot = String.valueOf(node.getOrDefault("sourceRoot", ""));
        if (!(node.get("sources") instanceof List<?> sourceList)) {
            return sections;
        }
        List<?> contentList = (node.get("sourcesContent") instanceof List<?> c) ? c : List.of();

        for (int i = 0; i < sourceList.size(); i++) {
            String path = String.valueOf(sourceList.get(i));
            // sourceRoot is prefixed onto every entry. Ignoring it - as upstream did -
            // writes the tree at the wrong depth.
            sources.add(applySourceRoot(sourceRoot, path));

            Object content = (i < contentList.size()) ? contentList.get(i) : null;
            contents.add((content == null) ? null : String.valueOf(content));
        }
        return sections;
    }

    static String applySourceRoot(String sourceRoot, String path) {
        if (sourceRoot == null || sourceRoot.isBlank() || sourceRoot.equals("null")) {
            return path;
        }
        if (path.startsWith("/") || path.contains("://")) {
            return path;
        }
        return sourceRoot.endsWith("/") ? sourceRoot + path : sourceRoot + "/" + path;
    }

    /** Cheap check before committing to a parse. */
    public static boolean looksLikeSourceMap(String head) {
        return head.contains("\"sources\"")
                && (head.contains("\"mappings\"") || head.contains("\"sections\""));
    }
}
