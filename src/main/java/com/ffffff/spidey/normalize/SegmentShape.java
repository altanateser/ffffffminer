package com.ffffff.spidey.normalize;

/**
 * What a single path segment looks like, and therefore how it should be templated.
 *
 * <p>Ordering matters where shapes overlap: a 32-character hex string is also "base64-ish"
 * by a loose reading, so {@link PathNormalizer} tests the specific shapes before the
 * general ones.
 */
public enum SegmentShape {

    /** All digits. The classic auto-increment primary key, and the best IDOR candidate. */
    NUMERIC("{id}", true),

    /** RFC 4122 canonical form. */
    UUID("{uuid}", true),

    /** 24 hex characters - a MongoDB ObjectId. */
    OBJECT_ID("{oid}", true),

    /** 32, 40 or 64 hex characters - MD5, SHA-1, SHA-256, or a session token. */
    HASH("{hash}", true),

    /** ISO calendar date, common in archive and report paths. */
    DATE("{date}", false),

    /** Long opaque base64-ish string: a signed token, a nonce, an encoded id. */
    TOKEN("{token}", true),

    /**
     * Not a recognisable shape, but the position varies too much across sibling requests to
     * be a route literal. Assigned by the cardinality rule rather than by inspection.
     */
    SLUG("{slug}", true),

    /** A fixed part of the route. Kept verbatim. */
    LITERAL(null, false);

    private final String placeholder;
    private final boolean objectReference;

    SegmentShape(String placeholder, boolean objectReference) {
        this.placeholder = placeholder;
        this.objectReference = objectReference;
    }

    /** The templated form, or {@code null} for {@link #LITERAL}. */
    public String placeholder() {
        return placeholder;
    }

    /**
     * True when this segment names a specific object the caller chose.
     *
     * <p>This, not the placeholder itself, is what the IDOR detector keys off: swapping
     * {@code {date}} is a different test from swapping {@code {id}}.
     */
    public boolean isObjectReference() {
        return objectReference;
    }
}
