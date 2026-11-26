package com.ffffff.miner.js.deps;

import com.ffffff.miner.core.Json;
import com.ffffff.miner.core.MarkerRange;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.ScanBody;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Finds package references in whatever a site happens to expose.
 *
 * <p>Three sources, in descending order of reliability: a manifest that parses (a served
 * {@code package.json}, {@code composer.json} and so on), {@code /node_modules/} paths
 * left behind in bundles and source maps, and bare import specifiers in unbundled ESM.
 */
public final class DependencyExtractor {

    /**
     * @param ecosystem which registry the name belongs to
     * @param name      the package name
     * @param version   declared version, or empty when only the name was disclosed
     * @param source    how it was found, for the finding detail
     * @param range     where it appeared
     */
    public record Reference(Ecosystem ecosystem, String name, String version,
                            String source, MarkerRange range) {

        /** A name-only disclosure cannot be version-checked, only existence-checked. */
        public boolean nameOnly() {
            return version == null || version.isBlank();
        }
    }

    /** Version strings that mean "not from the public registry". */
    private static final Set<String> NON_REGISTRY_MARKERS =
            Set.of("git", "git+", "file:", "link:", "workspace:", "npm:", "bitbucket",
                    "github:", "gitlab:", "http://", "https://", "portal:");

    private final PatternSet patterns;

    public DependencyExtractor(RegexEngine engine) {
        this.patterns = PatternSet.builder(engine)
                .maxMatchesPerPattern(2000)
                // Paths left in bundles, source maps and stack traces.
                .add("node_modules", "/node_modules/(@[a-z0-9._\\-]+/[a-z0-9._\\-]+|[a-z0-9._\\-]+)/",
                        RegexEngine.CASE_INSENSITIVE, 1, "/node_modules/")
                // Bare ESM specifiers: import x from "lodash". A specifier starting with
                // . or / is a local file, not a package.
                .add("esm.import", "\\bfrom\\s*[\"'](@[a-z0-9._\\-]+/[a-z0-9._\\-]+|[a-z][a-z0-9._\\-]{1,60})[\"']",
                        RegexEngine.CASE_INSENSITIVE, 1, "from\"", "from '", "from\t", "from \"", "from'")
                .add("cjs.require", "\\brequire\\s*\\(\\s*[\"'](@[a-z0-9._\\-]+/[a-z0-9._\\-]+|[a-z][a-z0-9._\\-]{1,60})[\"']\\s*\\)",
                        RegexEngine.CASE_INSENSITIVE, 1, "require(")
                .build();
    }

    /** Extracts everything findable in one body. */
    public List<Reference> extract(ScanBody body, String url) {
        Map<String, Reference> unique = new LinkedHashMap<>();

        // A parseable manifest is authoritative, so try it first and let it win.
        for (Reference reference : fromManifest(body, url)) {
            unique.putIfAbsent(key(reference), reference);
        }

        for (PatternSet.PatternMatch match : patterns.scan(body).matches()) {
            String name = match.value().toLowerCase(Locale.ROOT);
            if (!Ecosystem.NPM.isValidName(name)) {
                continue;
            }
            String source = switch (match.patternId()) {
                case "node_modules" -> "node_modules path";
                case "esm.import" -> "ESM import";
                default -> "CommonJS require";
            };
            Reference reference = new Reference(Ecosystem.NPM, name, "", source, match.range());
            unique.putIfAbsent(key(reference), reference);
        }
        return new ArrayList<>(unique.values());
    }

    private static String key(Reference r) {
        return r.ecosystem() + " " + r.name();
    }

    /**
     * Parses a dependency manifest if this response is one.
     *
     * <p>Structural parsing rather than regex: upstream's
     * {@code dependencies...\{(.*?)}?} pattern breaks on nested objects and on any
     * formatting it did not anticipate.
     */
    private List<Reference> fromManifest(ScanBody body, String url) {
        List<Reference> out = new ArrayList<>();
        String head = body.prefix(2048);
        String lower = url.toLowerCase(Locale.ROOT);

        boolean looksJson = head.stripLeading().startsWith("{");
        if (!looksJson) {
            out.addAll(fromGoMod(body, lower));
            out.addAll(fromRequirements(body, lower));
            out.addAll(fromGemfile(body, lower));
            return out;
        }

        Map<String, Object> document;
        try {
            document = Json.readObject(body.text());
        } catch (RuntimeException e) {
            return out;
        }

        boolean isComposer = lower.endsWith("composer.json") || document.containsKey("require-dev");
        Ecosystem ecosystem = isComposer ? Ecosystem.PACKAGIST : Ecosystem.NPM;

        for (String section : new String[]{
                "dependencies", "devDependencies", "peerDependencies", "optionalDependencies",
                "require", "require-dev"}) {
            if (!(document.get(section) instanceof Map<?, ?> deps)) {
                continue;
            }
            for (Map.Entry<?, ?> entry : deps.entrySet()) {
                String name = String.valueOf(entry.getKey());
                String version = String.valueOf(entry.getValue());
                if (isComposer && (name.equals("php") || name.startsWith("ext-"))) {
                    continue; // platform requirements, not packages
                }
                if (!ecosystem.isValidName(name)) {
                    continue;
                }
                out.add(new Reference(ecosystem, name, version, section, new MarkerRange(0, 0)));
            }
        }

        // An import map names packages too.
        if (document.get("imports") instanceof Map<?, ?> imports) {
            for (Map.Entry<?, ?> entry : imports.entrySet()) {
                String name = String.valueOf(entry.getKey()).replaceAll("/$", "");
                if (Ecosystem.NPM.isValidName(name)) {
                    out.add(new Reference(Ecosystem.NPM, name, "", "import map", new MarkerRange(0, 0)));
                }
            }
        }
        return out;
    }

    private List<Reference> fromGoMod(ScanBody body, String lowerUrl) {
        List<Reference> out = new ArrayList<>();
        if (!lowerUrl.endsWith("go.mod") && !body.prefix(256).startsWith("module ")) {
            return out;
        }
        for (String line : body.text().split("\n")) {
            String trimmed = line.trim();
            if (trimmed.startsWith("//") || trimmed.isEmpty()) {
                continue;
            }
            trimmed = trimmed.replaceFirst("^require\\s+", "");
            String[] parts = trimmed.split("\\s+");
            if (parts.length >= 2 && Ecosystem.GO.isValidName(parts[0])) {
                out.add(new Reference(Ecosystem.GO, parts[0], parts[1], "go.mod",
                        new MarkerRange(0, 0)));
            }
        }
        return out;
    }

    private List<Reference> fromRequirements(ScanBody body, String lowerUrl) {
        List<Reference> out = new ArrayList<>();
        if (!lowerUrl.endsWith("requirements.txt")) {
            return out;
        }
        for (String line : body.text().split("\n")) {
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#") || trimmed.startsWith("-")) {
                continue;
            }
            String name = trimmed.split("[\\[<>=!~;\\s]", 2)[0].trim();
            if (Ecosystem.PYPI.isValidName(name)) {
                String version = trimmed.length() > name.length()
                        ? trimmed.substring(name.length()).trim() : "";
                out.add(new Reference(Ecosystem.PYPI, name, version, "requirements.txt",
                        new MarkerRange(0, 0)));
            }
        }
        return out;
    }

    private List<Reference> fromGemfile(ScanBody body, String lowerUrl) {
        List<Reference> out = new ArrayList<>();
        if (!lowerUrl.endsWith("gemfile") && !lowerUrl.endsWith("gemfile.lock")) {
            return out;
        }
        for (String line : body.text().split("\n")) {
            String trimmed = line.trim();
            if (!trimmed.startsWith("gem ")) {
                continue;
            }
            String[] parts = trimmed.split("['\"]");
            if (parts.length >= 2 && Ecosystem.RUBYGEMS.isValidName(parts[1])) {
                out.add(new Reference(Ecosystem.RUBYGEMS, parts[1], "", "Gemfile",
                        new MarkerRange(0, 0)));
            }
        }
        return out;
    }

    /**
     * True if the version pins the package somewhere other than the public registry -
     * a git URL, a file path, a workspace link. Those are not confusable and reporting
     * them as such is noise.
     */
    public static boolean isNonRegistryVersion(String version) {
        if (version == null || version.isBlank()) {
            return false;
        }
        String lower = version.toLowerCase(Locale.ROOT);
        for (String marker : NON_REGISTRY_MARKERS) {
            if (lower.startsWith(marker) || lower.contains(marker)) {
                return true;
            }
        }
        return false;
    }
}
