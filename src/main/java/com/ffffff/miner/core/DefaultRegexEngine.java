package com.ffffff.miner.core;

import com.ffffff.miner.logging.MinerLog;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * {@link RegexEngine} backed by RE2, falling back to {@code java.util.regex} for the
 * constructs RE2 cannot express.
 */
public final class DefaultRegexEngine implements RegexEngine {

    private final MinerLog.Tagged log;
    private final Set<String> warnedFallbacks = ConcurrentHashMap.newKeySet();

    public DefaultRegexEngine(MinerLog.Tagged log) {
        this.log = log;
    }

    @Override
    public CompiledPattern compile(String id, String regex, int flags) {
        try {
            return new Re2Pattern(id, com.google.re2j.Pattern.compile(regex, re2Flags(flags)));
        } catch (com.google.re2j.PatternSyntaxException | UnsupportedOperationException e) {
            // Almost always lookaround or a backreference.
            if (warnedFallbacks.add(id)) {
                log.warn("pattern '" + id + "' is not RE2-compatible (" + e.getMessage()
                        + "); falling back to java.util.regex, which will only be run on "
                        + "bodies under the size cap");
            }
            try {
                return new JavaPattern(id, java.util.regex.Pattern.compile(regex, javaFlags(flags)));
            } catch (java.util.regex.PatternSyntaxException e2) {
                throw new IllegalArgumentException("pattern '" + id + "' does not compile: "
                        + e2.getMessage(), e2);
            }
        }
    }

    private static int re2Flags(int flags) {
        int out = 0;
        if ((flags & CASE_INSENSITIVE) != 0) {
            out |= com.google.re2j.Pattern.CASE_INSENSITIVE;
        }
        if ((flags & MULTILINE) != 0) {
            out |= com.google.re2j.Pattern.MULTILINE;
        }
        if ((flags & DOTALL) != 0) {
            out |= com.google.re2j.Pattern.DOTALL;
        }
        return out;
    }

    private static int javaFlags(int flags) {
        int out = 0;
        if ((flags & CASE_INSENSITIVE) != 0) {
            out |= java.util.regex.Pattern.CASE_INSENSITIVE;
        }
        if ((flags & MULTILINE) != 0) {
            out |= java.util.regex.Pattern.MULTILINE;
        }
        if ((flags & DOTALL) != 0) {
            out |= java.util.regex.Pattern.DOTALL;
        }
        return out;
    }

    /** Guards against a zero-width match looping forever on the same offset. */
    private static int advance(int current, int matchEnd, int matchStart) {
        return (matchEnd == matchStart) ? matchEnd + 1 : matchEnd;
    }

    private record Re2Pattern(String id, com.google.re2j.Pattern pattern) implements CompiledPattern {

        @Override
        public Flavor flavor() {
            return Flavor.RE2;
        }

        @Override
        public List<RegexMatch> findAll(String text, int group, int maxMatches) {
            List<RegexMatch> out = new ArrayList<>();
            com.google.re2j.Matcher m = pattern.matcher(text);
            int from = 0;
            while (from <= text.length() && out.size() < maxMatches && m.find(from)) {
                int effective = (group <= m.groupCount()) ? group : 0;
                String value = m.group(effective);
                if (value != null) {
                    out.add(new RegexMatch(m.start(), m.end(), value,
                            m.start(effective), m.end(effective)));
                }
                from = advance(from, m.end(), m.start());
            }
            return out;
        }
    }

    private record JavaPattern(String id, java.util.regex.Pattern pattern) implements CompiledPattern {

        @Override
        public Flavor flavor() {
            return Flavor.JAVA;
        }

        @Override
        public List<RegexMatch> findAll(String text, int group, int maxMatches) {
            List<RegexMatch> out = new ArrayList<>();
            java.util.regex.Matcher m = pattern.matcher(text);
            while (out.size() < maxMatches && m.find()) {
                int effective = (group <= m.groupCount()) ? group : 0;
                String value = m.group(effective);
                if (value != null) {
                    out.add(new RegexMatch(m.start(), m.end(), value,
                            m.start(effective), m.end(effective)));
                }
                if (m.end() == m.start()) {
                    if (m.end() >= text.length()) {
                        break;
                    }
                    m.region(m.end() + 1, text.length());
                }
            }
            return out;
        }
    }
}
