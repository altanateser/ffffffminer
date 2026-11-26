package com.ffffff.miner.config;

import com.ffffff.miner.logging.MinerLog;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * The single registry of every setting in the extension.
 *
 * <p>Replaces upstream param-miner's {@code ConfigurableSettings} / {@code SettingsBox}
 * pair, which shared one flat global namespace with no ownership and no types. Here each
 * subsystem {@link #claim(String)}s a prefix and may only register within it, so two
 * engines cannot silently collide on a key.
 *
 * <p>Values are live; a running scan reads a {@link SettingsSnapshot} instead.
 */
public final class SettingsRegistry {

    /** Notified when a value under the subscribed prefix changes. */
    @FunctionalInterface
    public interface ChangeListener {
        void onChanged(String key, Object oldValue, Object newValue);
    }

    private final Map<String, SettingDefinition<?>> definitions = new LinkedHashMap<>();
    private final Map<String, Object> values = new ConcurrentHashMap<>();
    private final Set<String> claimedPrefixes = new LinkedHashSet<>();
    private final Map<String, String> sectionTitles = new LinkedHashMap<>();
    private final List<Subscription> listeners = new CopyOnWriteArrayList<>();

    private final SettingsStore store;
    private final MinerLog.Tagged log;

    private record Subscription(String prefix, ChangeListener listener) {
    }

    public SettingsRegistry(SettingsStore store, MinerLog.Tagged log) {
        this.store = store;
        this.log = log;
    }

    /** Loads persisted values. Call once, before any subsystem registers. */
    public synchronized void loadPersisted() {
        Map<String, Object> persisted = store.load();
        values.putAll(persisted);
        log.info("loaded " + persisted.size() + " persisted setting(s) from " + store.describe());
    }

    /**
     * Reserves a key prefix for one subsystem.
     *
     * @return a registrar that refuses to register outside the prefix
     * @throws IllegalStateException if the prefix is already claimed
     */
    public synchronized Registrar claim(String prefix) {
        if (!prefix.startsWith("fm.") || !prefix.endsWith(".")) {
            throw new IllegalArgumentException("prefix must look like \"fm.section.\", got: " + prefix);
        }
        if (!claimedPrefixes.add(prefix)) {
            throw new IllegalStateException("settings prefix already claimed: " + prefix);
        }
        return new Registrar(this, prefix);
    }

    /** Human-readable title for a section, shown as the settings group header. */
    public synchronized void describeSection(String section, String title) {
        sectionTitles.put(section, title);
    }

    public synchronized String sectionTitle(String section) {
        return sectionTitles.getOrDefault(section, section);
    }

    synchronized <T> void register(SettingDefinition<T> definition, String requiredPrefix) {
        if (!definition.key().startsWith(requiredPrefix)) {
            throw new IllegalArgumentException(
                    "setting " + definition.key() + " is outside claimed prefix " + requiredPrefix);
        }
        SettingDefinition<?> existing = definitions.putIfAbsent(definition.key(), definition);
        if (existing != null) {
            throw new IllegalStateException("setting already registered: " + definition.key());
        }
        // Normalise anything loaded from disk into the declared type now, so nothing
        // downstream ever sees a Long where an Integer was declared.
        values.compute(definition.key(),
                (k, raw) -> (raw == null) ? definition.defaultValue() : definition.coerce(raw));
    }

    public synchronized List<SettingDefinition<?>> definitions() {
        return new ArrayList<>(definitions.values());
    }

    /** Section names in registration order. */
    public synchronized List<String> sections() {
        List<String> out = new ArrayList<>();
        for (SettingDefinition<?> d : definitions.values()) {
            if (!out.contains(d.section())) {
                out.add(d.section());
            }
        }
        return out;
    }

    public <T> T get(SettingDefinition<T> definition) {
        return definition.coerce(values.get(definition.key()));
    }

    /** Sets a value, persists, and notifies listeners. No-op if unchanged. */
    public <T> void set(SettingDefinition<T> definition, T value) {
        T coerced = definition.coerce(value);
        Object previous = values.put(definition.key(), coerced);
        if (java.util.Objects.equals(previous, coerced)) {
            return;
        }
        persist();
        notifyListeners(definition.key(), previous, coerced);
    }

    /** Restores every setting to its declared default. */
    public synchronized void resetToDefaults() {
        for (SettingDefinition<?> d : definitions.values()) {
            Object previous = values.put(d.key(), d.defaultValue());
            if (!java.util.Objects.equals(previous, d.defaultValue())) {
                notifyListeners(d.key(), previous, d.defaultValue());
            }
        }
        persist();
    }

    /** An immutable copy for handing to a scan. */
    public SettingsSnapshot snapshot() {
        return new SettingsSnapshot(new LinkedHashMap<>(values));
    }

    /**
     * Subscribes to changes under a key prefix.
     *
     * <p>Used for live reconfiguration, e.g. the thread pool resizing itself when
     * {@code fm.exec.thread-pool-size} changes.
     */
    public void addListener(String keyPrefix, ChangeListener listener) {
        listeners.add(new Subscription(keyPrefix, listener));
    }

    private void notifyListeners(String key, Object oldValue, Object newValue) {
        for (Subscription s : listeners) {
            if (!key.startsWith(s.prefix())) {
                continue;
            }
            try {
                s.listener().onChanged(key, oldValue, newValue);
            } catch (RuntimeException e) {
                log.warn("a settings listener for " + key + " threw", e);
            }
        }
    }

    private void persist() {
        try {
            store.save(new LinkedHashMap<>(values));
        } catch (RuntimeException e) {
            log.error("could not persist settings", e);
        }
    }

    /** Prefix-scoped registration handle handed out by {@link #claim(String)}. */
    public static final class Registrar {
        private final SettingsRegistry registry;
        private final String prefix;

        private Registrar(SettingsRegistry registry, String prefix) {
            this.registry = registry;
            this.prefix = prefix;
        }

        /** Registers and returns the definition, so callers can assign it to a constant. */
        public <T> SettingDefinition<T> add(SettingDefinition<T> definition) {
            registry.register(definition, prefix);
            return definition;
        }

        public Registrar section(String section, String title) {
            registry.describeSection(section, title);
            return this;
        }

        public String prefix() {
            return prefix;
        }
    }
}
