package com.ffffff.miner.config;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * An immutable point-in-time copy of every setting value.
 *
 * <p>This is the core guarantee of the settings system. A scan is handed a snapshot when
 * it starts and reads only from that, so editing a setting in the UI mid-run can never
 * change the behaviour of a scan already in flight - which upstream param-miner also got
 * right, and which is easy to lose in a rewrite.
 */
public final class SettingsSnapshot {

    private final Map<String, Object> values;

    SettingsSnapshot(Map<String, Object> values) {
        this.values = Collections.unmodifiableMap(new LinkedHashMap<>(values));
    }

    /** Typed read. Falls back to the definition's default if absent or uninterpretable. */
    public <T> T get(SettingDefinition<T> definition) {
        return definition.coerce(values.get(definition.key()));
    }

    public boolean bool(SettingDefinition<Boolean> definition) {
        return get(definition);
    }

    public int integer(SettingDefinition<Integer> definition) {
        return get(definition);
    }

    public double decimal(SettingDefinition<Double> definition) {
        return get(definition);
    }

    public String string(SettingDefinition<String> definition) {
        return get(definition);
    }

    /** Resolves an enum-valued setting back to its constant. */
    public <E extends Enum<E>> E asEnum(SettingDefinition<String> definition, Class<E> type, E fallback) {
        try {
            return Enum.valueOf(type, get(definition));
        } catch (IllegalArgumentException | NullPointerException e) {
            return fallback;
        }
    }

    /** Raw view, for persistence and export. */
    public Map<String, Object> asMap() {
        return values;
    }

    /** A snapshot narrowed to keys under {@code prefix}, for per-scan settings dialogs. */
    public SettingsSnapshot view(String prefix) {
        Map<String, Object> subset = new LinkedHashMap<>();
        values.forEach((k, v) -> {
            if (k.startsWith(prefix)) {
                subset.put(k, v);
            }
        });
        return new SettingsSnapshot(subset);
    }

    @Override
    public String toString() {
        return "SettingsSnapshot(" + values.size() + " values)";
    }
}
