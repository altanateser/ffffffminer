package com.ffffff.miner.logging;

import burp.api.montoya.logging.Logging;

import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Logging facade over Burp's {@code api.logging()}.
 *
 * <p>Everything goes to the in-memory ring buffer that backs the Log panel. Only WARN
 * and above, plus anything at or over the configured threshold, also reaches Burp's
 * Output tab - Burp's own pane is slow and shared, so flooding it with TRACE would make
 * Burp itself sluggish. ERROR additionally goes to Burp's Errors tab.
 *
 * <p>Holds no reference to the config package: the threshold is pushed in via
 * {@link #setThreshold}, so {@code config} can depend on {@code logging} and not the
 * other way round.
 */
public final class MinerLog {

    /** Notified on every accepted entry, for the UI. */
    @FunctionalInterface
    public interface Listener {
        void onEntry(LogEntry entry);
    }

    private final Logging burp;
    private final LogRingBuffer buffer;
    private final AtomicLong sequence = new AtomicLong();
    private final List<Listener> listeners = new CopyOnWriteArrayList<>();

    private volatile LogLevel threshold = LogLevel.INFO;
    private volatile boolean mirrorToBurpOutput = true;

    public MinerLog(Logging burp, int bufferCapacity) {
        this.burp = burp;
        this.buffer = new LogRingBuffer(bufferCapacity);
    }

    /** A logger bound to a tag, e.g. {@code log.tagged("param.headers")}. */
    public Tagged tagged(String tag) {
        return new Tagged(this, tag);
    }

    public void setThreshold(LogLevel level) {
        this.threshold = (level == null) ? LogLevel.INFO : level;
    }

    public LogLevel threshold() {
        return threshold;
    }

    public void setMirrorToBurpOutput(boolean mirror) {
        this.mirrorToBurpOutput = mirror;
    }

    public LogRingBuffer buffer() {
        return buffer;
    }

    public void addListener(Listener listener) {
        listeners.add(listener);
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }

    void log(LogLevel level, String tag, String message, Throwable error) {
        if (!level.atLeast(threshold)) {
            return;
        }
        LogEntry entry = new LogEntry(
                sequence.incrementAndGet(), Instant.now(), level, tag, message, error);
        buffer.add(entry);

        for (Listener l : listeners) {
            try {
                l.onEntry(entry);
            } catch (RuntimeException e) {
                // A broken listener must never break logging, and must not recurse.
            }
        }

        if (burp == null) {
            return;
        }
        try {
            if (level == LogLevel.ERROR) {
                if (error != null) {
                    burp.logToError(entry.format(), error);
                } else {
                    burp.logToError(entry.format());
                }
            } else if (mirrorToBurpOutput) {
                burp.logToOutput(entry.format());
            }
        } catch (Throwable t) {
            // Burp's logging can throw during unload; losing a line beats propagating.
        }
    }

    /** A logger bound to one tag. Cheap to create; hold one per component. */
    public static final class Tagged {
        private final MinerLog parent;
        private final String tag;

        private Tagged(MinerLog parent, String tag) {
            this.parent = parent;
            this.tag = tag;
        }

        public String tag() {
            return tag;
        }

        /** Child logger, e.g. {@code log.child("secrets")} under tag {@code js}. */
        public Tagged child(String suffix) {
            return new Tagged(parent, tag + "." + suffix);
        }

        public void trace(String message) {
            parent.log(LogLevel.TRACE, tag, message, null);
        }

        public void debug(String message) {
            parent.log(LogLevel.DEBUG, tag, message, null);
        }

        public void info(String message) {
            parent.log(LogLevel.INFO, tag, message, null);
        }

        public void warn(String message) {
            parent.log(LogLevel.WARN, tag, message, null);
        }

        public void warn(String message, Throwable error) {
            parent.log(LogLevel.WARN, tag, message, error);
        }

        public void error(String message) {
            parent.log(LogLevel.ERROR, tag, message, null);
        }

        public void error(String message, Throwable error) {
            parent.log(LogLevel.ERROR, tag, message, error);
        }
    }
}
