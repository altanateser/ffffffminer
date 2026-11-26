package com.ffffff.miner.core;

/**
 * A byte range within a request or response, used to highlight evidence.
 *
 * <p><b>Byte</b> offsets, not character offsets. HTTP bodies are bytes, and a multi-byte
 * UTF-8 sequence earlier in the body would shift every character offset after it - so
 * a marker computed from a decoded String lands in the wrong place. Analysers that match
 * against text must decode with ISO-8859-1, which is byte-transparent, so offsets stay
 * valid.
 *
 * @param start inclusive
 * @param end   exclusive
 */
public record MarkerRange(int start, int end) {

    public MarkerRange {
        if (start < 0 || end < start) {
            throw new IllegalArgumentException("invalid marker range [" + start + ", " + end + ")");
        }
    }

    public int length() {
        return end - start;
    }

    public boolean overlaps(MarkerRange other) {
        return start < other.end && other.start < end;
    }
}
