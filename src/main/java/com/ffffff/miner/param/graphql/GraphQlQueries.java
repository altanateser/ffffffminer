package com.ffffff.miner.param.graphql;

import com.ffffff.miner.core.Json;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/** Building and reading GraphQL requests and responses. */
public final class GraphQlQueries {

    private GraphQlQueries() {
    }

    /** Wraps a query string in the standard JSON envelope. */
    public static String wrap(String query) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("query", query);
        return Json.writeCompact(body);
    }

    /**
     * Counts errors that mean "this field does not exist".
     *
     * <p>Deliberately message-shape based rather than code based: the wording is stable
     * across the major server implementations, while error codes are not, and several
     * servers omit them entirely.
     */
    public static int countUnknownFieldErrors(String body) {
        if (body == null || body.isEmpty()) {
            return 0;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        int count = 0;
        for (String marker : new String[]{
                "cannot query field", "unknown field", "field does not exist",
                "no field named", "unknown argument", "does not have a field"}) {
            int from = lower.indexOf(marker);
            while (from >= 0) {
                count++;
                from = lower.indexOf(marker, from + marker.length());
            }
        }
        return count;
    }

    /**
     * Pulls the field names a server names in its error messages.
     *
     * <p>Many servers include a "did you mean" suggestion listing real fields, which hands
     * over part of the schema for free.
     */
    public static Set<String> suggestedNames(String body) {
        Set<String> names = new LinkedHashSet<>();
        if (body == null) {
            return names;
        }
        String lower = body.toLowerCase(Locale.ROOT);
        int from = lower.indexOf("did you mean");
        while (from >= 0) {
            int end = Math.min(body.length(), from + 400);
            String window = body.substring(from, end);
            // The quotes are often backslash-escaped, because the suggestion is embedded
            // in a JSON string that itself came from the server's error formatter.
            java.util.regex.Matcher matcher = java.util.regex.Pattern
                    .compile("\\\\?[\"'`]([A-Za-z_][A-Za-z0-9_]{1,60})\\\\?[\"'`]")
                    .matcher(window);
            while (matcher.find()) {
                names.add(matcher.group(1));
            }
            from = lower.indexOf("did you mean", from + 12);
        }
        return names;
    }

    /** True if this looks like a GraphQL endpoint's response. */
    public static boolean looksLikeGraphQl(String body) {
        if (body == null || body.isEmpty()) {
            return false;
        }
        String head = body.length() > 4096 ? body.substring(0, 4096) : body;
        return head.contains("\"data\"") || head.contains("\"errors\"")
                || head.contains("GraphQL") || head.contains("graphql");
    }

    /** A minimal query used to check an endpoint answers GraphQL at all. */
    public static String probeQuery() {
        return wrap("{__typename}");
    }

    /**
     * Candidate field names, seeded from a wordlist and from conventional GraphQL naming.
     *
     * <p>GraphQL schemas are conventionally camelCase, while parameter wordlists are
     * lowercase, so each base name is also offered in the shapes a schema actually uses.
     */
    public static List<String> candidatesFrom(List<String> baseNames, int limit) {
        Set<String> out = new LinkedHashSet<>();
        for (String name : baseNames) {
            if (out.size() >= limit) {
                break;
            }
            if (!isValidName(name)) {
                continue;
            }
            out.add(name);
            out.add(camelCase(name));
            out.add(pluralise(name));
            out.add(camelCase("get_" + name));
        }
        List<String> result = new ArrayList<>(out.size());
        for (String name : out) {
            if (isValidName(name) && result.size() < limit) {
                result.add(name);
            }
        }
        return result;
    }

    public static boolean isValidName(String name) {
        if (name == null || name.isEmpty() || name.length() > 60) {
            return false;
        }
        if (!Character.isLetter(name.charAt(0)) && name.charAt(0) != '_') {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!Character.isLetterOrDigit(c) && c != '_') {
                return false;
            }
        }
        return true;
    }

    public static String camelCase(String name) {
        String[] parts = name.split("[_\\-]");
        if (parts.length == 1) {
            return name;
        }
        StringBuilder out = new StringBuilder(parts[0]);
        for (int i = 1; i < parts.length; i++) {
            if (parts[i].isEmpty()) {
                continue;
            }
            out.append(Character.toUpperCase(parts[i].charAt(0))).append(parts[i].substring(1));
        }
        return out.toString();
    }

    public static String pluralise(String name) {
        if (name.endsWith("s") || name.endsWith("x") || name.endsWith("z")) {
            return name + "es";
        }
        if (name.endsWith("y") && name.length() > 1
                && "aeiou".indexOf(name.charAt(name.length() - 2)) < 0) {
            return name.substring(0, name.length() - 1) + "ies";
        }
        return name + "s";
    }
}
