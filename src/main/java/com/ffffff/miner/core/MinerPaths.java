package com.ffffff.miner.core;

import com.ffffff.miner.Branding;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Set;

/**
 * On-disk layout under {@code ~/.ffffffminer/}.
 *
 * <pre>
 *   settings.json          extension configuration
 *   findings/              append log + snapshots + message bodies
 *   cache/                 response dedup cache, npm registry cache
 *   exports/               generated HTML/JSON/CSV reports
 *   dumps/                 reconstructed source maps and dumped static files
 *   oast/                  provider session state (0600)
 *   logs/                  optional rolling file log
 * </pre>
 */
public final class MinerPaths {

    private final Path home;

    private MinerPaths(Path home) {
        this.home = home;
    }

    /**
     * Resolves the data directory and creates it. Honours the {@code ffffffminer.home}
     * system property so tests can redirect it.
     *
     * @throws IOException if the directory cannot be created
     */
    public static MinerPaths create() throws IOException {
        String override = System.getProperty(Branding.HOME_PROPERTY);
        Path home = (override == null || override.isBlank())
                ? Path.of(System.getProperty("user.home"), Branding.HOME_DIR_NAME)
                : Path.of(override);

        Files.createDirectories(home);
        restrictToOwner(home);
        return new MinerPaths(home);
    }

    public Path home() {
        return home;
    }

    public Path settingsFile() {
        return home.resolve("settings.json");
    }

    public Path findings() {
        return home.resolve("findings");
    }

    public Path cache() {
        return home.resolve("cache");
    }

    public Path exports() {
        return home.resolve("exports");
    }

    public Path dumps() {
        return home.resolve("dumps");
    }

    public Path oast() {
        return home.resolve("oast");
    }

    public Path logs() {
        return home.resolve("logs");
    }

    /** Creates a subdirectory on demand. Callers create only what they use. */
    public Path ensure(Path dir) throws IOException {
        Files.createDirectories(dir);
        return dir;
    }

    /**
     * Best-effort 0700. The store holds findings and OAST secrets, so it should not be
     * world-readable; on filesystems without POSIX permissions this is a no-op.
     */
    private static void restrictToOwner(Path dir) {
        try {
            Set<PosixFilePermission> owner = PosixFilePermissions.fromString("rwx------");
            Files.setPosixFilePermissions(dir, owner);
        } catch (UnsupportedOperationException | IOException ignored) {
            // Non-POSIX filesystem, or the directory is not ours to chmod.
        }
    }
}
