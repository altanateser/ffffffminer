package com.ffffff.spidey.runner;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/**
 * Turns a request body back into bytes without corrupting either half of it.
 *
 * <p>Captured bodies are decoded ISO-8859-1, one character per byte, so they round-trip exactly.
 * Payloads, on the other hand, are ordinary strings that may contain characters above 255. A
 * body built from both cannot be encoded with either charset alone: ISO-8859-1 turns the
 * payload's non-Latin characters into question marks, and UTF-8 double-encodes every original
 * byte above 127. So each character is encoded on its own terms.
 */
public final class WireBytes {

    private WireBytes() {
    }

    public static byte[] encode(String text) {
        if (text == null || text.isEmpty()) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(text.length() + 16);
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c <= 0xff) {
                out.write(c);
            } else {
                int end = Character.isHighSurrogate(c) && i + 1 < text.length() ? i + 2 : i + 1;
                byte[] utf8 = text.substring(i, end).getBytes(StandardCharsets.UTF_8);
                out.write(utf8, 0, utf8.length);
                i = end - 1;
            }
        }
        return out.toByteArray();
    }
}
