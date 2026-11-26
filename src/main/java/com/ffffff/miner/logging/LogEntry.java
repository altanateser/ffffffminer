package com.ffffff.miner.logging;

import java.time.Instant;

/**
 * One log line.
 *
 * @param sequence monotonic id, so the UI can tell what it has already rendered
 * @param at       when it happened
 * @param level    severity
 * @param tag      hierarchical, dotted, e.g. {@code param.headers} - the UI filters by prefix
 * @param message  the text
 * @param error    optional throwable
 */
public record LogEntry(long sequence, Instant at, LogLevel level, String tag, String message, Throwable error) {

    /** Single-line rendering for the log panel and the file log. */
    public String format() {
        StringBuilder sb = new StringBuilder(message.length() + 48);
        sb.append(at).append("  ")
                .append(String.format("%-5s", level))
                .append("  [").append(tag).append("]  ")
                .append(message);
        if (error != null) {
            sb.append("  <-- ").append(error.getClass().getSimpleName());
            if (error.getMessage() != null) {
                sb.append(": ").append(error.getMessage());
            }
        }
        return sb.toString();
    }
}
