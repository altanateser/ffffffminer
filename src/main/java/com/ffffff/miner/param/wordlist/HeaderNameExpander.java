package com.ffffff.miner.param.wordlist;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Expands a list of header names into the variants applications actually accept.
 *
 * <p>Header handling is inconsistent in a way parameter handling is not. The same value
 * may be read as {@code X-Forwarded-For}, {@code Forwarded-For} or
 * {@code X_Forwarded_For} depending on the framework, the web server, and whatever
 * proxy is in front. Testing only the canonical spelling misses a large fraction of
 * what is live, so each name is expanded into its plausible spellings.
 *
 * <p>Expansion multiplies the candidate list, which is affordable precisely because
 * bucketed search eliminates whole batches per request.
 */
public final class HeaderNameExpander {

    /** What to generate. */
    public record Options(boolean underscoreVariants,
                          boolean xPrefixVariants,
                          boolean pascalCase,
                          boolean lowercase) {

        public static Options defaults() {
            return new Options(false, true, false, true);
        }

        public static Options all() {
            return new Options(true, true, true, false);
        }
    }

    private HeaderNameExpander() {
    }

    /**
     * Expands names, preserving order and dropping anything illegal in a header name.
     *
     * @param exclusions names to leave out entirely, typically the boring-header list
     */
    public static List<String> expand(List<String> names, Options options, Set<String> exclusions) {
        Set<String> out = new LinkedHashSet<>(names.size() * 2);

        for (String raw : names) {
            String name = raw.trim();
            if (name.isEmpty()) {
                continue;
            }

            Set<String> variants = new LinkedHashSet<>(4);
            variants.add(name);

            // Some stacks normalise dashes to underscores, and a few read only the
            // underscore form; nginx notably drops underscore headers by default, which
            // is itself worth knowing about.
            if (options.underscoreVariants() && name.indexOf('-') >= 0) {
                variants.add(name.replace('-', '_'));
            }

            // Toggle the x- prefix both directions: an application reading
            // X-Original-Url may equally read Original-Url, and vice versa.
            if (options.xPrefixVariants()) {
                List<String> base = new ArrayList<>(variants);
                for (String variant : base) {
                    String lower = variant.toLowerCase(Locale.ROOT);
                    if (lower.startsWith("x-") || lower.startsWith("x_")) {
                        variants.add(variant.substring(2));
                    } else {
                        variants.add("x-" + variant);
                    }
                }
            }

            if (options.pascalCase()) {
                List<String> base = new ArrayList<>(variants);
                for (String variant : base) {
                    variants.add(toHyphenatedPascalCase(variant));
                }
            }

            for (String variant : variants) {
                String candidate = options.lowercase()
                        ? variant.toLowerCase(Locale.ROOT)
                        : variant;
                if (isUsable(candidate) && !exclusions.contains(candidate.toLowerCase(Locale.ROOT))) {
                    out.add(candidate);
                }
            }
        }
        return new ArrayList<>(out);
    }

    /**
     * {@code x-forwarded-for} to {@code X-Forwarded-For}.
     *
     * <p>Capitalisation deliberately does not resume after a {@code %}: a name containing
     * a format specifier such as {@code %s} is a template that some frameworks
     * interpolate, and uppercasing it changes what it does.
     */
    static String toHyphenatedPascalCase(String name) {
        StringBuilder out = new StringBuilder(name.length());
        boolean capitaliseNext = true;
        boolean afterPercent = false;

        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '%') {
                afterPercent = true;
                capitaliseNext = false;
                out.append(c);
                continue;
            }
            if (c == '-' || c == '_') {
                capitaliseNext = !afterPercent;
                out.append(c);
                continue;
            }
            out.append(capitaliseNext ? Character.toUpperCase(c) : Character.toLowerCase(c));
            capitaliseNext = false;
        }
        return out.toString();
    }

    /**
     * A header name must be a valid HTTP token, and must not start with a digit -
     * some stacks silently drop those, so testing them wastes requests.
     */
    static boolean isUsable(String name) {
        if (name == null || name.isEmpty() || Character.isDigit(name.charAt(0))) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            boolean token = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '-' || c == '_' || c == '.' || c == '~' || c == '%'
                    || c == '!' || c == '#' || c == '$' || c == '&' || c == '\''
                    || c == '*' || c == '+' || c == '^' || c == '`' || c == '|';
            if (!token) {
                return false;
            }
        }
        return true;
    }
}
