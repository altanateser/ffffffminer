package com.ffffff.miner.core;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;

import java.nio.charset.StandardCharsets;

/**
 * A response body, decoded exactly once and shared by every analyser.
 *
 * <p>This is a performance primitive, not a convenience. With dozens of detection
 * patterns running over multi-megabyte bundles, decoding per analyser would mean dozens
 * of full copies of every response. Analysers receive one of these and reuse
 * {@link #text()}.
 *
 * <p>The decode is <b>ISO-8859-1</b>, deliberately. It is byte-transparent - every byte
 * maps to exactly one char and back - so a character offset into {@link #text()} is also
 * a byte offset into {@link #bytes()}, and evidence markers land in the right place. A
 * UTF-8 decode would shift every offset after the first multi-byte sequence, which is a
 * subtle way to make highlights wrong on exactly the pages that matter.
 */
public final class ScanBody {

    private final byte[] bytes;
    private final int bodyOffset;
    private String text;

    private ScanBody(byte[] bytes, int bodyOffset) {
        this.bytes = bytes;
        this.bodyOffset = bodyOffset;
    }

    /** Empty body, for requests with no response. */
    public static ScanBody empty() {
        return new ScanBody(new byte[0], 0);
    }

    public static ScanBody of(byte[] bytes) {
        return new ScanBody(bytes == null ? new byte[0] : bytes, 0);
    }

    /**
     * Extracts the body of a response.
     *
     * @param maxBytes bodies larger than this are truncated rather than skipped; a
     *                 30&nbsp;MB bundle still usually has its secrets near the top
     */
    public static ScanBody fromResponse(HttpRequestResponse message, int maxBytes) {
        try {
            HttpResponse response = message.response();
            if (response == null) {
                return empty();
            }
            byte[] body = response.body().getBytes();
            if (body.length > maxBytes) {
                byte[] truncated = new byte[maxBytes];
                System.arraycopy(body, 0, truncated, 0, maxBytes);
                return new ScanBody(truncated, 0);
            }
            return new ScanBody(body, 0);
        } catch (RuntimeException e) {
            return empty();
        }
    }

    public byte[] bytes() {
        return bytes;
    }

    public int length() {
        return bytes.length;
    }

    public boolean isEmpty() {
        return bytes.length == 0;
    }

    /**
     * Offset of the body within the full message, added to markers so they line up
     * against the whole response rather than the body alone.
     */
    public int bodyOffset() {
        return bodyOffset;
    }

    /** The decoded body. Computed on first call, then reused. */
    public String text() {
        String local = text;
        if (local == null) {
            local = new String(bytes, StandardCharsets.ISO_8859_1);
            text = local;
        }
        return local;
    }

    /** First {@code n} characters, for cheap sniffing without decoding everything. */
    public String prefix(int n) {
        int end = Math.min(n, bytes.length);
        return new String(bytes, 0, end, StandardCharsets.ISO_8859_1);
    }
}
