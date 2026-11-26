package com.ffffff.spidey.model;

import java.util.Locale;

/**
 * One HTTP header, captured as observed.
 *
 * <p>Header names are compared case-insensitively per RFC 9110, but the original casing is
 * preserved because it is occasionally itself the finding - a backend that emits
 * {@code X-Powered-By} where the front end emits {@code x-powered-by} is two different
 * servers.
 */
public record Header(String name, String value) {

    public Header {
        name = name == null ? "" : name.trim();
        value = value == null ? "" : value.trim();
    }

    public String lowerName() {
        return name.toLowerCase(Locale.ROOT);
    }

    public boolean is(String candidate) {
        return name.equalsIgnoreCase(candidate);
    }
}
