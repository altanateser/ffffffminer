package com.ffffff.miner.config;

import burp.api.montoya.persistence.Preferences;
import com.ffffff.miner.core.AtomicFiles;
import com.ffffff.miner.core.Json;
import com.ffffff.miner.logging.MinerLog;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

/**
 * Persists setting values.
 *
 * <p><b>One authority:</b> {@code ~/.ffffffminer/settings.json} when the data directory
 * is usable, otherwise Burp's {@code api.persistence().preferences()}. Never both -
 * two writable stores means an unresolvable conflict on the next load.
 *
 * <p>The file is preferred because on Community there are no project files, so
 * file-backed settings survive Burp restarts, apply across projects, and can be copied
 * between machines. Preferences is the fallback for when the home directory could not be
 * created.
 */
public final class SettingsStore {

    private static final String PREFERENCES_KEY = "fm.settings.json";
    private static final int SCHEMA_VERSION = 1;

    private final Optional<Path> file;
    private final Preferences preferences;
    private final MinerLog.Tagged log;

    public SettingsStore(Optional<Path> file, Preferences preferences, MinerLog.Tagged log) {
        this.file = file;
        this.preferences = preferences;
        this.log = log;
    }

    /** Where values are actually being kept, for the banner and the settings UI. */
    public String describe() {
        return file.map(Path::toString).orElse("Burp preferences (no data directory)");
    }

    public Map<String, Object> load() {
        String json = readRaw();
        if (json == null || json.isBlank()) {
            return new LinkedHashMap<>();
        }
        try {
            Map<String, Object> document = Json.readObject(json);
            Object values = document.get("values");
            if (values instanceof Map<?, ?> map) {
                Map<String, Object> out = new LinkedHashMap<>();
                map.forEach((k, v) -> out.put(String.valueOf(k), v));
                return out;
            }
            // A bare map with no envelope: tolerate it as a hand-edited file.
            document.remove("schema");
            return document;
        } catch (RuntimeException e) {
            log.warn("settings file is not valid JSON; falling back to defaults "
                    + "(the file is left in place, not overwritten until you change a setting)", e);
            return new LinkedHashMap<>();
        }
    }

    public void save(Map<String, Object> values) {
        Map<String, Object> document = new LinkedHashMap<>();
        document.put("schema", SCHEMA_VERSION);
        document.put("tool", "ffffffminer");
        document.put("values", values);
        String json = Json.write(document);

        if (file.isPresent()) {
            try {
                AtomicFiles.writeString(file.get(), json);
                return;
            } catch (Exception e) {
                log.error("could not write " + file.get() + "; settings will not persist", e);
                return;
            }
        }
        try {
            preferences.setString(PREFERENCES_KEY, json);
        } catch (Throwable t) {
            log.error("could not write settings to Burp preferences", t);
        }
    }

    private String readRaw() {
        if (file.isPresent()) {
            try {
                Path p = file.get();
                return Files.exists(p) ? Files.readString(p, StandardCharsets.UTF_8) : null;
            } catch (Exception e) {
                log.warn("could not read " + file.get(), e);
                return null;
            }
        }
        try {
            return preferences.getString(PREFERENCES_KEY);
        } catch (Throwable t) {
            return null;
        }
    }
}
