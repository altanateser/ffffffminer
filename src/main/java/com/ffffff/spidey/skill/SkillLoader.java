package com.ffffff.spidey.skill;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Finds skills on the classpath and on disk, and merges the two.
 *
 * <p>Built-in skills ship inside the jar and are copied to the user's skills directory the
 * first time spidEy runs, so the pack is there to read, copy and edit rather than being an
 * opaque resource. From then on the directory wins: a user file with the same {@code id} as
 * a built-in replaces it entirely.
 *
 * <p>Replacement is by {@code id}, not by filename, which is what makes overriding
 * discoverable. Renaming {@code ssrf.md} to {@code ssrf-tuned.md} and editing the payloads
 * still shadows the built-in, and the Skills pane can say which file won.
 */
public final class SkillLoader {

    /** Directory inside the jar, and the manifest the build generates for it. */
    private static final String RESOURCE_ROOT = "/spidey/skills/";
    private static final String INDEX = RESOURCE_ROOT + "index.txt";

    /** One skill file and how it turned out. */
    public record Loaded(List<Skill> skills, Map<String, String> failures) {

        public Loaded {
            skills = skills == null ? List.of() : List.copyOf(skills);
            failures = failures == null ? Map.of() : Map.copyOf(failures);
        }
    }

    private SkillLoader() {
    }

    /**
     * Loads the built-in pack, then overlays anything in {@code userDir}.
     *
     * <p>A missing or unreadable {@code userDir} is not an error - it simply contributes
     * nothing. spidEy has to work on a machine where the directory was never created.
     */
    public static Loaded load(Path userDir) {
        Map<String, Skill> byId = new LinkedHashMap<>();
        Map<String, String> failures = new LinkedHashMap<>();

        Loaded builtIn = loadBuiltIns();
        for (Skill skill : builtIn.skills()) {
            byId.put(skill.id(), skill);
        }
        failures.putAll(builtIn.failures());

        if (userDir != null && Files.isDirectory(userDir)) {
            Loaded user = loadDirectory(userDir);
            for (Skill skill : user.skills()) {
                byId.put(skill.id(), skill);
            }
            failures.putAll(user.failures());
        }

        return new Loaded(List.copyOf(byId.values()), failures);
    }

    /** Reads the pack bundled in the jar, using the index the build generated. */
    public static Loaded loadBuiltIns() {
        List<Skill> skills = new ArrayList<>();
        Map<String, String> failures = new LinkedHashMap<>();

        for (String name : builtInNames()) {
            String resource = RESOURCE_ROOT + name;
            try (InputStream in = SkillLoader.class.getResourceAsStream(resource)) {
                if (in == null) {
                    failures.put(name, "listed in index.txt but not present in the jar");
                    continue;
                }
                skills.add(SkillParser.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8),
                        "built-in:" + name));
            } catch (IOException | RuntimeException e) {
                failures.put(name, describe(e));
            }
        }
        return new Loaded(skills, failures);
    }

    /** Filenames of the bundled pack. Empty when the index is missing, never an exception. */
    public static List<String> builtInNames() {
        try (InputStream in = SkillLoader.class.getResourceAsStream(INDEX)) {
            if (in == null) {
                return List.of();
            }
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines()
                    .map(String::trim)
                    .filter(s -> !s.isEmpty() && s.endsWith(".md"))
                    .toList();
        } catch (IOException e) {
            return List.of();
        }
    }

    /** Reads every {@code *.md} directly inside a directory. Not recursive, by design. */
    public static Loaded loadDirectory(Path dir) {
        List<Skill> skills = new ArrayList<>();
        Map<String, String> failures = new LinkedHashMap<>();

        try (Stream<Path> files = Files.list(dir)) {
            List<Path> ordered = files
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith(".md"))
                    .sorted()
                    .toList();
            for (Path file : ordered) {
                try {
                    skills.add(SkillParser.parse(Files.readString(file, StandardCharsets.UTF_8),
                            file.toString()));
                } catch (IOException | RuntimeException e) {
                    failures.put(file.getFileName().toString(), describe(e));
                }
            }
        } catch (IOException e) {
            failures.put(dir.toString(), "cannot list directory: " + e.getMessage());
        }
        return new Loaded(skills, failures);
    }

    /** What a sync did, for the log and the status line. */
    /**
     * @param removed untouched copies of built-ins that no longer ship - renamed or merged -
     *                deleted so they do not keep loading next to their replacement
     */
    public record SyncReport(List<String> added, List<String> updated, List<String> keptEdited,
                             List<String> removed) {

        public SyncReport {
            added = List.copyOf(added);
            updated = List.copyOf(updated);
            keptEdited = List.copyOf(keptEdited);
            removed = List.copyOf(removed);
        }

        public SyncReport(List<String> added, List<String> updated, List<String> keptEdited) {
            this(added, updated, keptEdited, List.of());
        }
    }

    /** Fingerprints of what spidEy last copied into the skills directory, one line per file. */
    static final String MANIFEST = ".spidey-builtins";

    /** Fingerprints of built-ins shipped before the manifest existed. */
    private static final String PREVIOUS = RESOURCE_ROOT + "previous-builtins.txt";

    /**
     * Brings the user's copies of the built-in skills up to date, without touching their edits.
     *
     * <p>The first version of this only ever copied files that were missing, to protect edits.
     * But it could not tell an edit from an untouched old copy, so a fixed built-in never reached
     * anyone who had already run spidEy once: their stale copy kept overriding it, by id,
     * forever. Three skills fixed for firing on every form POST went on firing in Burp, while
     * every test passed - the tests load the built-ins from the jar and never saw the copy.
     *
     * <p>So spidEy now records the fingerprint of every file it writes. On each start a copy
     * whose fingerprint still matches what spidEy wrote is untouched, and is replaced with the
     * current built-in; one that differs was edited, and is kept and reported. Copies made before
     * the manifest existed are recognised against the fingerprints of the versions shipped then.
     */
    public static SyncReport syncBuiltIns(Path dir) {
        try {
            Files.createDirectories(dir);
        } catch (IOException e) {
            throw new UncheckedIOException("cannot create skills directory " + dir, e);
        }
        Map<String, String> manifest = readHashes(dir.resolve(MANIFEST));
        Map<String, java.util.Set<String>> previous = readPrevious();
        List<String> added = new ArrayList<>();
        List<String> updated = new ArrayList<>();
        List<String> keptEdited = new ArrayList<>();

        for (String name : builtInNames()) {
            byte[] current;
            try (InputStream in = SkillLoader.class.getResourceAsStream(RESOURCE_ROOT + name)) {
                if (in == null) {
                    continue;
                }
                current = in.readAllBytes();
            } catch (IOException e) {
                continue;
            }
            String currentHash = sha256(current);
            Path target = dir.resolve(name);
            try {
                if (!Files.exists(target)) {
                    Files.write(target, current);
                    manifest.put(name, currentHash);
                    added.add(name);
                    continue;
                }
                String onDisk = sha256(Files.readAllBytes(target));
                if (onDisk.equals(currentHash)) {
                    manifest.put(name, currentHash);
                    continue;
                }
                boolean untouched = onDisk.equals(manifest.get(name))
                        || previous.getOrDefault(name, java.util.Set.of()).contains(onDisk);
                if (untouched) {
                    Files.write(target, current);
                    manifest.put(name, currentHash);
                    updated.add(name);
                } else if (!currentHash.equals(manifest.get(name))) {
                    // An edited copy, and the built-in has changed underneath it since it was
                    // copied. Keep the edit, but say so: the tester should compare the two.
                    keptEdited.add(name);
                }
            } catch (IOException e) {
                // One unwritable file must not stop the rest from being synced.
            }
        }
        // Built-ins that were retired. Only a copy spidEy wrote and nobody edited is removed: an
        // edited one is the tester's skill now, whatever it started as.
        List<String> removed = new ArrayList<>();
        java.util.Set<String> shipping = new java.util.HashSet<>(builtInNames());
        for (String name : List.copyOf(manifest.keySet())) {
            if (shipping.contains(name)) {
                continue;
            }
            Path target = dir.resolve(name);
            try {
                if (!Files.exists(target)) {
                    manifest.remove(name);
                } else if (sha256(Files.readAllBytes(target)).equals(manifest.get(name))) {
                    Files.delete(target);
                    manifest.remove(name);
                    removed.add(name);
                }
            } catch (IOException e) {
                // Leave it; the next sync tries again.
            }
        }
        writeHashes(dir.resolve(MANIFEST), manifest);
        return new SyncReport(added, updated, keptEdited, removed);
    }

    /** Kept for callers that only want the names written. */
    public static List<String> extractBuiltIns(Path dir) {
        SyncReport report = syncBuiltIns(dir);
        List<String> written = new ArrayList<>(report.added());
        written.addAll(report.updated());
        return written;
    }

    static String sha256(byte[] bytes) {
        try {
            byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(bytes);
            StringBuilder out = new StringBuilder(64);
            for (byte b : digest) {
                out.append(Character.forDigit((b >> 4) & 0xf, 16)).append(Character.forDigit(b & 0xf, 16));
            }
            return out.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static Map<String, String> readHashes(Path file) {
        Map<String, String> out = new LinkedHashMap<>();
        if (!Files.isReadable(file)) {
            return out;
        }
        try {
            for (String line : Files.readAllLines(file, StandardCharsets.UTF_8)) {
                String[] parts = line.strip().split(" ", 2);
                if (parts.length == 2 && !line.startsWith("#")) {
                    out.put(parts[1].strip(), parts[0].strip());
                }
            }
        } catch (IOException e) {
            return new LinkedHashMap<>();
        }
        return out;
    }

    private static void writeHashes(Path file, Map<String, String> hashes) {
        StringBuilder text = new StringBuilder("# What spidEy last copied here. Do not edit.\n");
        hashes.forEach((name, hash) -> text.append(hash).append(' ').append(name).append('\n'));
        try {
            com.ffffff.miner.core.AtomicFiles.writeString(file, text.toString());
        } catch (IOException e) {
            // Without a manifest the next start treats copies conservatively, as possible edits.
        }
    }

    private static Map<String, java.util.Set<String>> readPrevious() {
        Map<String, java.util.Set<String>> out = new LinkedHashMap<>();
        try (InputStream in = SkillLoader.class.getResourceAsStream(PREVIOUS)) {
            if (in == null) {
                return out;
            }
            for (String line : new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().toList()) {
                String[] parts = line.strip().split(" ", 2);
                if (parts.length == 2 && !line.startsWith("#")) {
                    out.computeIfAbsent(parts[1].strip(), k -> new java.util.HashSet<>()).add(parts[0].strip());
                }
            }
        } catch (IOException e) {
            return out;
        }
        return out;
    }

    private static String describe(Exception e) {
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.toString() : message;
    }
}
