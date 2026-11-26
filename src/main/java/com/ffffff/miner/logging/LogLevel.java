package com.ffffff.miner.logging;

/** Severity of a log entry. Ordinal order is the threshold order. */
public enum LogLevel {
    TRACE,
    DEBUG,
    INFO,
    WARN,
    ERROR;

    public boolean atLeast(LogLevel threshold) {
        return ordinal() >= threshold.ordinal();
    }
}
