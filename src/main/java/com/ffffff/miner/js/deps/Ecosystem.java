package com.ffffff.miner.js.deps;

import java.util.Locale;
import java.util.Set;

/**
 * A package registry, and how to ask it whether a name is taken.
 *
 * <p>Dependency confusion is not an npm-only problem - every ecosystem with a public
 * registry and a resolution order that prefers it has the same weakness - but upstream
 * js-miner only ever checked npm.
 *
 * <p>Each entry knows how to build a lookup URL and what "unclaimed" looks like, since
 * that differs: most registries 404, Go's proxy can 410, and Maven Central always returns
 * 200 with a result count instead.
 */
public enum Ecosystem {

    NPM("npm", "https://registry.npmjs.org/%s") {
        @Override
        public boolean isValidName(String name) {
            if (name == null || name.isBlank() || name.length() > 214) {
                return false;
            }
            String candidate = name.startsWith("@") ? name.substring(name.indexOf('/') + 1) : name;
            if (candidate.isBlank()) {
                return false;
            }
            if (!name.equals(name.toLowerCase(Locale.ROOT))) {
                return false;
            }
            if (name.startsWith(".") || name.startsWith("_")) {
                return false;
            }
            if (!name.trim().equals(name)) {
                return false;
            }
            for (char c : new char[]{'~', '\'', '!', '(', ')', '*', '"', ' ', '\\'}) {
                if (name.indexOf(c) >= 0) {
                    return false;
                }
            }
            return !RESERVED_NPM.contains(name);
        }
    },

    PYPI("PyPI", "https://pypi.org/pypi/%s/json") {
        @Override
        public boolean isValidName(String name) {
            return name != null && name.matches("[A-Za-z0-9]([A-Za-z0-9._\\-]{0,98}[A-Za-z0-9])?");
        }
    },

    RUBYGEMS("RubyGems", "https://rubygems.org/api/v1/gems/%s.json") {
        @Override
        public boolean isValidName(String name) {
            return name != null && name.matches("[A-Za-z0-9][A-Za-z0-9._\\-]{0,99}");
        }
    },

    PACKAGIST("Packagist", "https://repo.packagist.org/p2/%s.json") {
        @Override
        public boolean isValidName(String name) {
            // Composer names are always vendor/package.
            return name != null && name.matches("[a-z0-9]([_.\\-]?[a-z0-9]+)*/[a-z0-9]([_.\\-]?[a-z0-9]+)*");
        }
    },

    CRATES("crates.io", "https://crates.io/api/v1/crates/%s") {
        @Override
        public boolean isValidName(String name) {
            return name != null && name.matches("[A-Za-z0-9][A-Za-z0-9_\\-]{0,63}");
        }
    },

    GO("Go modules", "https://proxy.golang.org/%s/@v/list") {
        @Override
        public boolean isValidName(String name) {
            // A module path is host-like plus at least one path segment.
            return name != null && name.matches("[a-z0-9.\\-]+\\.[a-z]{2,}(/[A-Za-z0-9._\\-~]+){1,10}");
        }

        @Override
        public String lookupUrl(String name) {
            // The proxy requires lowercase-escaped paths; uppercase becomes !x.
            StringBuilder escaped = new StringBuilder(name.length() + 8);
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (Character.isUpperCase(c)) {
                    escaped.append('!').append(Character.toLowerCase(c));
                } else {
                    escaped.append(c);
                }
            }
            return String.format(urlTemplate, escaped);
        }
    },

    MAVEN("Maven Central",
            "https://search.maven.org/solrsearch/select?q=g:%%22%s%%22+AND+a:%%22%s%%22&rows=1&wt=json") {
        @Override
        public boolean isValidName(String name) {
            return name != null && name.matches("[A-Za-z0-9._\\-]+:[A-Za-z0-9._\\-]+");
        }

        @Override
        public String lookupUrl(String name) {
            int colon = name.indexOf(':');
            return String.format(urlTemplate, name.substring(0, colon), name.substring(colon + 1));
        }

        @Override
        public Verdict interpret(int status, String body) {
            // Maven Central answers 200 with a count rather than 404ing.
            if (status != 200) {
                return Verdict.UNKNOWN;
            }
            return body.contains("\"numFound\":0") ? Verdict.UNCLAIMED : Verdict.CLAIMED;
        }
    };

    /** What a registry lookup told us. */
    public enum Verdict {
        /** The name is registered; nothing to see. */
        CLAIMED,
        /** The name is free - anyone can publish it, including an attacker. */
        UNCLAIMED,
        /** The registry did not give a usable answer. Never reported as a finding. */
        UNKNOWN
    }

    private static final Set<String> RESERVED_NPM = Set.of("node_modules", "favicon.ico");

    private final String displayName;
    protected final String urlTemplate;

    Ecosystem(String displayName, String urlTemplate) {
        this.displayName = displayName;
        this.urlTemplate = urlTemplate;
    }

    public String displayName() {
        return displayName;
    }

    public abstract boolean isValidName(String name);

    public String lookupUrl(String name) {
        return String.format(urlTemplate, name);
    }

    /**
     * Interprets a lookup response.
     *
     * <p>Only a definite 404 means unclaimed. A 5xx, a timeout or a rate-limit response
     * yields {@link Verdict#UNKNOWN}, because reporting "this package is unregistered"
     * off the back of a registry outage would be a high-severity false positive.
     */
    public Verdict interpret(int status, String body) {
        if (status == 404 || status == 410) {
            return Verdict.UNCLAIMED;
        }
        if (status >= 200 && status < 300) {
            return Verdict.CLAIMED;
        }
        return Verdict.UNKNOWN;
    }

    /** Reachability probe target, used once per scan before any lookups. */
    public String healthCheckUrl() {
        return switch (this) {
            case NPM -> "https://registry.npmjs.org/npm";
            case PYPI -> "https://pypi.org/pypi/pip/json";
            case RUBYGEMS -> "https://rubygems.org/api/v1/gems/rake.json";
            case PACKAGIST -> "https://repo.packagist.org/p2/monolog/monolog.json";
            case CRATES -> "https://crates.io/api/v1/crates/serde";
            case GO -> "https://proxy.golang.org/golang.org/x/text/@v/list";
            case MAVEN -> lookupUrl("com.google.guava:guava");
        };
    }
}
