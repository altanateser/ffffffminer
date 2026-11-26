package com.ffffff.spidey.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Deterministic identifiers.
 *
 * <p>Every id in spidEy is a pure function of the thing it names, never a counter and never
 * random. That is what makes a re-analysis on a retest <em>merge</em> into the existing
 * sidecar file instead of duplicating it: the same endpoint plus the same skill plus the
 * same test always yields the same {@code ChecklistItem.id}, so the tester's status and
 * notes from three weeks ago land back on the right row.
 *
 * <p>Truncated to 128 bits. Collision risk across the few hundred thousand ids an
 * engagement could produce is negligible, and short ids keep the sidecar file readable.
 */
public final class Ids {

    private Ids() {
    }

    public static String of(String... parts) {
        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            // SHA-256 is mandated by the platform; absence means a broken JRE.
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
        for (String part : parts) {
            digest.update((part == null ? "" : part).getBytes(StandardCharsets.UTF_8));
            // Separator prevents ("ab","c") and ("a","bc") hashing alike.
            digest.update((byte) 0x1f);
        }
        byte[] hash = digest.digest();
        StringBuilder out = new StringBuilder(32);
        for (int i = 0; i < 16; i++) {
            out.append(Character.forDigit((hash[i] >> 4) & 0xf, 16));
            out.append(Character.forDigit(hash[i] & 0xf, 16));
        }
        return out.toString();
    }
}
