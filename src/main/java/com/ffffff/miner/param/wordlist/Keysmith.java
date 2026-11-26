package com.ffffff.miner.param.wordlist;

import com.ffffff.miner.core.Json;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Harvests candidate names from the traffic itself.
 *
 * <p>Consistently the highest-yield source. A generic wordlist has to guess that an
 * application calls something {@code userId}; the application's own JSON, HTML and
 * JavaScript already say so. These names are tested first, before any bundled list,
 * because a hit here is far more likely and costs the same.
 */
public final class Keysmith {

    /** Names shorter than this are too generic to be worth a request. */
    private static final int MIN_LENGTH = 2;

    private Keysmith() {
    }

    /**
     * Extracts plausible names from a body.
     *
     * @param maxLength names longer than this are skipped as almost certainly data
     * @param limit     cap on how many are returned
     */
    public static List<String> harvest(String body, int maxLength, int limit) {
        Set<String> names = new LinkedHashSet<>();

        collectJsonKeys(body, names, maxLength, limit);
        collectHtmlNames(body, names, maxLength, limit);
        collectAssignments(body, names, maxLength, limit);

        return new ArrayList<>(names);
    }

    /** Keys from a JSON document, recursively, including nested objects and arrays. */
    private static void collectJsonKeys(String body, Set<String> names, int maxLength, int limit) {
        String trimmed = body.stripLeading();
        if (trimmed.isEmpty() || (trimmed.charAt(0) != '{' && trimmed.charAt(0) != '[')) {
            return;
        }
        try {
            walk(Json.read(body), names, maxLength, limit, 0);
        } catch (RuntimeException e) {
            // Not valid JSON, or nested past anything sensible. The other collectors
            // still get their turn.
        }
    }

    private static void walk(Object node, Set<String> names, int maxLength, int limit, int depth) {
        if (depth > 20 || names.size() >= limit) {
            return;
        }
        if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> entry : map.entrySet()) {
                add(names, String.valueOf(entry.getKey()), maxLength, limit);
                walk(entry.getValue(), names, maxLength, limit, depth + 1);
            }
        } else if (node instanceof List<?> list) {
            for (Object item : list) {
                walk(item, names, maxLength, limit, depth + 1);
            }
        }
    }

    /**
     * {@code name=} and {@code id=} attributes from HTML forms.
     *
     * <p>A form field the server accepts but the page hides is exactly the kind of thing
     * this whole technique is looking for.
     */
    private static void collectHtmlNames(String body, Set<String> names, int maxLength, int limit) {
        for (String attribute : new String[]{"name=", "id=", "data-name="}) {
            int from = 0;
            while (names.size() < limit) {
                int index = indexOfIgnoreCase(body, attribute, from);
                if (index < 0) {
                    break;
                }
                int valueStart = index + attribute.length();
                if (valueStart >= body.length()) {
                    break;
                }
                char quote = body.charAt(valueStart);
                int end;
                if (quote == '"' || quote == '\'') {
                    end = body.indexOf(quote, valueStart + 1);
                    if (end > 0) {
                        add(names, body.substring(valueStart + 1, end), maxLength, limit);
                    }
                    from = (end < 0) ? valueStart + 1 : end + 1;
                } else {
                    end = valueStart;
                    while (end < body.length() && !Character.isWhitespace(body.charAt(end))
                            && body.charAt(end) != '>') {
                        end++;
                    }
                    add(names, body.substring(valueStart, end), maxLength, limit);
                    from = end + 1;
                }
            }
        }
    }

    /** Identifiers on the left of an assignment or a colon in JavaScript. */
    private static void collectAssignments(String body, Set<String> names, int maxLength, int limit) {
        int length = body.length();
        int i = 0;
        while (i < length && names.size() < limit) {
            char c = body.charAt(i);
            if (!isIdentifierStart(c)) {
                i++;
                continue;
            }
            int start = i;
            while (i < length && isIdentifierPart(body.charAt(i))) {
                i++;
            }
            int end = i;

            // Skip whitespace, then look for : or = (but not ==, which is a comparison).
            int j = end;
            while (j < length && (body.charAt(j) == ' ' || body.charAt(j) == '\t')) {
                j++;
            }
            if (j < length) {
                char next = body.charAt(j);
                boolean assignment = (next == ':')
                        || (next == '=' && (j + 1 >= length || body.charAt(j + 1) != '='));
                if (assignment) {
                    add(names, body.substring(start, end), maxLength, limit);
                }
            }
        }
    }

    private static boolean isIdentifierStart(char c) {
        return Character.isLetter(c) || c == '_' || c == '$';
    }

    private static boolean isIdentifierPart(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '$' || c == '-';
    }

    private static void add(Set<String> names, String raw, int maxLength, int limit) {
        if (names.size() >= limit || raw == null) {
            return;
        }
        String name = raw.trim();
        if (name.length() < MIN_LENGTH || name.length() > maxLength) {
            return;
        }
        // Anything with structure in it is a value or a path, not a name.
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!(Character.isLetterOrDigit(c) || c == '_' || c == '-' || c == '.' || c == '$')) {
                return;
            }
        }
        if (Character.isDigit(name.charAt(0))) {
            return;
        }
        names.add(name.toLowerCase(Locale.ROOT));
    }

    private static int indexOfIgnoreCase(String haystack, String needle, int from) {
        int limit = haystack.length() - needle.length();
        for (int i = Math.max(0, from); i <= limit; i++) {
            if (haystack.regionMatches(true, i, needle, 0, needle.length())) {
                return i;
            }
        }
        return -1;
    }
}
