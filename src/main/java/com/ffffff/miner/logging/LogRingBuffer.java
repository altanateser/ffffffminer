package com.ffffff.miner.logging;

import java.util.ArrayList;
import java.util.List;

/**
 * Bounded circular buffer of log entries.
 *
 * <p>Bounded on purpose: an auto-mine run against a large site can emit hundreds of
 * thousands of lines, and an unbounded UI-backing list is a memory leak that looks like
 * one of ours. Oldest entries are dropped once capacity is reached.
 */
public final class LogRingBuffer {

    private final LogEntry[] entries;
    private int head;      // index of the next write
    private int size;
    private long dropped;

    public LogRingBuffer(int capacity) {
        if (capacity < 1) {
            throw new IllegalArgumentException("capacity must be positive");
        }
        this.entries = new LogEntry[capacity];
    }

    public synchronized void add(LogEntry entry) {
        if (size == entries.length) {
            dropped++;
        } else {
            size++;
        }
        entries[head] = entry;
        head = (head + 1) % entries.length;
    }

    /** A point-in-time copy, oldest first. */
    public synchronized List<LogEntry> snapshot() {
        List<LogEntry> out = new ArrayList<>(size);
        int start = (head - size + entries.length) % entries.length;
        for (int i = 0; i < size; i++) {
            out.add(entries[(start + i) % entries.length]);
        }
        return out;
    }

    /** Entries with a sequence greater than {@code afterSequence}, oldest first. */
    public synchronized List<LogEntry> since(long afterSequence) {
        List<LogEntry> out = new ArrayList<>();
        int start = (head - size + entries.length) % entries.length;
        for (int i = 0; i < size; i++) {
            LogEntry e = entries[(start + i) % entries.length];
            if (e.sequence() > afterSequence) {
                out.add(e);
            }
        }
        return out;
    }

    public synchronized int size() {
        return size;
    }

    public synchronized long droppedCount() {
        return dropped;
    }

    public synchronized void clear() {
        java.util.Arrays.fill(entries, null);
        head = 0;
        size = 0;
        dropped = 0;
    }
}
