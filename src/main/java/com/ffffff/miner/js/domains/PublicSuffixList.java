package com.ffffff.miner.js.domains;

import com.ffffff.miner.logging.MinerLog;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.zip.GZIPInputStream;

/**
 * Mozilla's Public Suffix List, used to find the registrable domain of a host.
 *
 * <p>Fixes a real correctness bug in js-miner. It derived the root domain with the regex
 * {@code [a-z0-9]+.[a-z0-9]+$}, which takes the last two labels - so for
 * {@code app.example.co.uk} it produced {@code co.uk}. The subdomain search pattern then
 * became {@code ([a-z-0-9]+[.])+co.uk}, which matches every unrelated UK domain mentioned
 * anywhere in the file. On a {@code .co.uk} target that turns the subdomain finding into
 * a list of other people's websites.
 *
 * <p>The ICANN section only. The PRIVATE section lists things like {@code github.io} and
 * {@code s3.amazonaws.com}; treating those as public suffixes would mean
 * {@code victim.github.io} has no registrable domain, when for our purposes it is exactly
 * the thing we want to group by.
 *
 * <p>See NOTICE - MPL 2.0.
 */
public final class PublicSuffixList {

    private static final String RESOURCE = "/psl/public_suffix_list.dat.gz";

    private final Set<String> rules;
    private final Set<String> wildcards;
    private final Set<String> exceptions;
    private final boolean loaded;

    private PublicSuffixList(Set<String> rules, Set<String> wildcards, Set<String> exceptions,
                             boolean loaded) {
        this.rules = rules;
        this.wildcards = wildcards;
        this.exceptions = exceptions;
        this.loaded = loaded;
    }

    public static PublicSuffixList load(MinerLog.Tagged log) {
        Set<String> rules = new HashSet<>(8192);
        Set<String> wildcards = new HashSet<>(64);
        Set<String> exceptions = new HashSet<>(64);

        try (InputStream raw = PublicSuffixList.class.getResourceAsStream(RESOURCE)) {
            if (raw == null) {
                log.error("the public suffix list is missing from the jar; domain grouping "
                        + "will fall back to a two-label guess, which is wrong for .co.uk "
                        + "and similar");
                return new PublicSuffixList(rules, wildcards, exceptions, false);
            }
            try (GZIPInputStream gz = new GZIPInputStream(raw);
                 BufferedReader reader = new BufferedReader(
                         new InputStreamReader(gz, StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String rule = line.trim().toLowerCase(Locale.ROOT);
                    if (rule.isEmpty() || rule.startsWith("//")) {
                        continue;
                    }
                    if (rule.startsWith("!")) {
                        exceptions.add(rule.substring(1));
                    } else if (rule.startsWith("*.")) {
                        wildcards.add(rule.substring(2));
                    } else {
                        rules.add(rule);
                    }
                }
            }
        } catch (IOException | RuntimeException e) {
            log.error("could not read the public suffix list", e);
            return new PublicSuffixList(rules, wildcards, exceptions, false);
        }
        log.debug("public suffix list loaded: " + rules.size() + " rules, "
                + wildcards.size() + " wildcards, " + exceptions.size() + " exceptions");
        return new PublicSuffixList(rules, wildcards, exceptions, true);
    }

    /** False if the resource was missing; callers degrade loudly rather than silently. */
    public boolean isLoaded() {
        return loaded;
    }

    /**
     * The public suffix of a host - the part nobody can register directly.
     *
     * <p>{@code example.co.uk} yields {@code co.uk}; {@code example.com} yields
     * {@code com}.
     */
    public String publicSuffixOf(String host) {
        String name = normalise(host);
        if (name.isEmpty()) {
            return "";
        }
        String[] labels = name.split("\\.");

        for (int i = 0; i < labels.length; i++) {
            String candidate = join(labels, i);

            // An exception rule means this candidate is registrable after all, so the
            // public suffix is one label shorter.
            if (exceptions.contains(candidate)) {
                return join(labels, i + 1);
            }
            if (rules.contains(candidate)) {
                return candidate;
            }
            // A wildcard rule such as *.ck means any label under ck is itself a suffix.
            if (i > 0 && wildcards.contains(join(labels, i))) {
                return join(labels, i - 1);
            }
        }
        // Unknown TLD: the list's default rule is that the last label is the suffix.
        return labels[labels.length - 1];
    }

    /**
     * The registrable domain - the public suffix plus one label.
     *
     * <p>{@code app.example.co.uk} yields {@code example.co.uk}, which is what "same
     * organisation" actually means.
     *
     * @return the registrable domain, or the host itself if it is a public suffix
     */
    public String registrableDomain(String host) {
        String name = normalise(host);
        if (name.isEmpty()) {
            return "";
        }
        String suffix = publicSuffixOf(name);
        if (name.equals(suffix)) {
            // The host *is* a public suffix, e.g. "co.uk". Nothing to register above it.
            return name;
        }
        String remainder = name.substring(0, name.length() - suffix.length() - 1);
        int lastDot = remainder.lastIndexOf('.');
        String label = (lastDot < 0) ? remainder : remainder.substring(lastDot + 1);
        return label + "." + suffix;
    }

    /** True if {@code candidate} is the same host as, or a subdomain of, {@code parent}. */
    public static boolean isSubdomainOf(String candidate, String parent) {
        String a = normalise(candidate);
        String b = normalise(parent);
        if (a.isEmpty() || b.isEmpty()) {
            return false;
        }
        // The dot matters: "notexample.com" must not count as a subdomain of
        // "example.com". js-miner's endsWith check accepted exactly that.
        return a.equals(b) || a.endsWith("." + b);
    }

    private static String normalise(String host) {
        if (host == null) {
            return "";
        }
        String name = host.trim().toLowerCase(Locale.ROOT);
        if (name.endsWith(".")) {
            name = name.substring(0, name.length() - 1);
        }
        int colon = name.indexOf(':');
        if (colon > 0) {
            name = name.substring(0, colon);
        }
        return name;
    }

    private static String join(String[] labels, int from) {
        if (from >= labels.length) {
            return "";
        }
        StringBuilder out = new StringBuilder();
        for (int i = from; i < labels.length; i++) {
            if (i > from) {
                out.append('.');
            }
            out.append(labels[i]);
        }
        return out.toString();
    }
}
