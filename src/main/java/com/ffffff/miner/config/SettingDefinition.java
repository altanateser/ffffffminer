package com.ffffff.miner.config;

import java.util.List;
import java.util.Objects;

/**
 * Declaration of one setting: its key, type, default, and how to present and validate it.
 *
 * <p>The definition <em>is</em> the key. Code refers to settings through a static
 * {@code SettingDefinition} constant rather than a bare string, so a typo is a compile
 * error and the type is carried through {@link SettingsSnapshot#get}.
 *
 * <p>Keys follow {@code fm.<section>.<setting>}, lowercase with hyphens inside segments,
 * e.g. {@code fm.exec.thread-pool-size}. The section segment groups settings in the UI.
 *
 * @param <T> {@code Boolean}, {@code Integer}, {@code Double}, or {@code String}
 */
public final class SettingDefinition<T> {

    private final String key;
    private final SettingType type;
    private final T defaultValue;
    private final String label;
    private final String description;
    private final Integer min;
    private final Integer max;
    private final List<String> options;

    private SettingDefinition(String key, SettingType type, T defaultValue, String label,
                              String description, Integer min, Integer max, List<String> options) {
        this.key = Objects.requireNonNull(key, "key");
        this.type = Objects.requireNonNull(type, "type");
        this.defaultValue = defaultValue;
        this.label = (label == null || label.isBlank()) ? deriveLabel(key) : label;
        this.description = (description == null) ? "" : description;
        this.min = min;
        this.max = max;
        this.options = (options == null) ? List.of() : List.copyOf(options);
    }

    public static SettingDefinition<Boolean> bool(String key, boolean def, String label, String description) {
        return new SettingDefinition<>(key, SettingType.BOOLEAN, def, label, description, null, null, null);
    }

    public static SettingDefinition<Integer> integer(String key, int def, int min, int max,
                                                     String label, String description) {
        if (def < min || def > max) {
            throw new IllegalArgumentException("default " + def + " outside [" + min + ", " + max + "] for " + key);
        }
        return new SettingDefinition<>(key, SettingType.INTEGER, def, label, description, min, max, null);
    }

    public static SettingDefinition<Double> decimal(String key, double def, String label, String description) {
        return new SettingDefinition<>(key, SettingType.DOUBLE, def, label, description, null, null, null);
    }

    public static SettingDefinition<String> string(String key, String def, String label, String description) {
        return new SettingDefinition<>(key, SettingType.STRING, def, label, description, null, null, null);
    }

    public static SettingDefinition<String> path(String key, String def, String label, String description) {
        return new SettingDefinition<>(key, SettingType.PATH, def, label, description, null, null, null);
    }

    public static SettingDefinition<String> enumerated(String key, String def, List<String> options,
                                                       String label, String description) {
        if (!options.contains(def)) {
            throw new IllegalArgumentException("default '" + def + "' not among options for " + key);
        }
        return new SettingDefinition<>(key, SettingType.ENUM, def, label, description, null, null, options);
    }

    /** Convenience for an enum-typed setting stored as its constant name. */
    public static <E extends Enum<E>> SettingDefinition<String> ofEnum(String key, E def, Class<E> enumType,
                                                                       String label, String description) {
        List<String> names = java.util.Arrays.stream(enumType.getEnumConstants()).map(Enum::name).toList();
        return enumerated(key, def.name(), names, label, description);
    }

    public String key() {
        return key;
    }

    public SettingType type() {
        return type;
    }

    public T defaultValue() {
        return defaultValue;
    }

    public String label() {
        return label;
    }

    public String description() {
        return description;
    }

    public List<String> options() {
        return options;
    }

    public Integer min() {
        return min;
    }

    public Integer max() {
        return max;
    }

    /** The {@code <section>} segment of the key, used to group the settings UI. */
    public String section() {
        String[] parts = key.split("\\.");
        return (parts.length >= 2) ? parts[1] : "general";
    }

    /**
     * Coerces a value loaded from disk (where an integer may have arrived as a
     * {@code Long}, or a boolean as a {@code String}) into this setting's type.
     *
     * @return the coerced value, or the default if the input cannot be interpreted
     */
    @SuppressWarnings("unchecked")
    public T coerce(Object raw) {
        if (raw == null) {
            return defaultValue;
        }
        try {
            return switch (type) {
                case BOOLEAN -> (T) (raw instanceof Boolean b ? b : Boolean.valueOf(raw.toString().trim()));
                case INTEGER -> {
                    int v = (raw instanceof Number n) ? n.intValue() : Integer.parseInt(raw.toString().trim());
                    yield (T) Integer.valueOf(clamp(v));
                }
                case DOUBLE -> (T) Double.valueOf(
                        (raw instanceof Number n) ? n.doubleValue() : Double.parseDouble(raw.toString().trim()));
                case ENUM -> {
                    String v = raw.toString();
                    yield (T) (options.contains(v) ? v : (String) defaultValue);
                }
                case STRING, PATH -> (T) raw.toString();
            };
        } catch (RuntimeException e) {
            return defaultValue;
        }
    }

    private int clamp(int v) {
        int lo = (min == null) ? Integer.MIN_VALUE : min;
        int hi = (max == null) ? Integer.MAX_VALUE : max;
        return Math.max(lo, Math.min(hi, v));
    }

    private static String deriveLabel(String key) {
        String[] parts = key.split("\\.");
        String last = parts[parts.length - 1].replace('-', ' ');
        return last.isEmpty() ? key : Character.toUpperCase(last.charAt(0)) + last.substring(1);
    }

    @Override
    public String toString() {
        return key;
    }

    @Override
    public boolean equals(Object o) {
        return (o instanceof SettingDefinition<?> other) && key.equals(other.key);
    }

    @Override
    public int hashCode() {
        return key.hashCode();
    }
}
