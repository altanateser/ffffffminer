package com.ffffff.miner.config;

/** Value kind of a setting; drives both the editor widget and coercion on load. */
public enum SettingType {
    BOOLEAN,
    INTEGER,
    DOUBLE,
    STRING,
    /** A filesystem path, rendered with a file chooser. */
    PATH,
    /** A string constrained to a fixed option list, rendered as a combo box. */
    ENUM
}
