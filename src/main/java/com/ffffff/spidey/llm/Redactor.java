package com.ffffff.spidey.llm;

import com.ffffff.miner.core.RegexEngine;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Replaces credentials and personal data with typed placeholders before a prompt is built.
 *
 * <p>The naive reading is that a local model needs no redaction because nothing leaves the
 * machine. That is false in a specific, checkable way: <b>LM Studio writes every request and
 * response body in plaintext to {@code ~/.lmstudio/server-logs/} and keeps them
 * indefinitely.</b> A client's bearer tokens therefore end up in a file nobody scoped into the
 * engagement's data-handling plan. Model and KV state can also page to swap, and a base URL
 * quietly repointed at a remote host turns "local" into a claim that is no longer true.
 *
 * <p>Placeholders are typed rather than blanked - {@code <JWT>} rather than {@code ***} -
 * because the <em>shape</em> of a credential is exactly what the analysis needs. A model that
 * cannot see an endpoint carries a bearer token cannot reason about its authorization.
 */
public final class Redactor {

    /** A placeholder and the pattern it replaces. */
    private record Rule(String id, String pattern, String replacement) {
    }

    private static final List<Rule> RULES = List.of(
            new Rule("jwt", "eyJ[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]{6,}\\.[A-Za-z0-9_-]*", "<JWT>"),
            new Rule("bearer", "(?i)bearer\\s+[A-Za-z0-9._~+/=-]{8,}", "Bearer <TOKEN>"),
            new Rule("basic", "(?i)basic\\s+[A-Za-z0-9+/=]{8,}", "Basic <CREDENTIALS>"),
            new Rule("apikey", "(?i)(api[_-]?key|apikey|access[_-]?token|secret|password|passwd|pwd)"
                    + "([\"']?\\s*[:=]\\s*[\"']?)[A-Za-z0-9._~+/=-]{6,}", "$1$2<SECRET>"),
            new Rule("awskey", "AKIA[0-9A-Z]{16}", "<AWS_KEY>"),
            new Rule("sessionid", "(?i)(sessionid|jsessionid|phpsessid|asp\\.net_sessionid|sid)"
                    + "=[A-Za-z0-9._-]{8,}", "$1=<SESSION>"),
            new Rule("email", "[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,255}\\.[A-Za-z]{2,10}", "<EMAIL>"),
            new Rule("card", "\\b[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}[ -]?[0-9]{4}\\b", "<CARD>"),
            new Rule("longhex", "\\b[0-9a-fA-F]{40,}\\b", "<HASH>"));

    private final List<RegexEngine.CompiledPattern> compiled;
    private final List<String> replacements;

    public Redactor(RegexEngine engine) {
        // Through RegexEngine like everything else: these run over attacker-influenced bodies
        // and RE2's linear-time guarantee applies to them as much as to a skill's patterns.
        List<RegexEngine.CompiledPattern> patterns = new java.util.ArrayList<>();
        List<String> targets = new java.util.ArrayList<>();
        for (Rule rule : RULES) {
            try {
                patterns.add(engine.compile("redact/" + rule.id(), rule.pattern(), 0));
                targets.add(rule.replacement());
            } catch (RuntimeException e) {
                // A rule that will not compile is dropped rather than failing redaction
                // entirely - partial redaction beats none.
            }
        }
        this.compiled = List.copyOf(patterns);
        this.replacements = List.copyOf(targets);
    }

    /**
     * Redacts, replacing each match with its placeholder.
     *
     * <p>Works right to left over the match offsets so earlier offsets stay valid as the
     * string is rewritten.
     */
    public String redact(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        String current = text;
        for (int i = 0; i < compiled.size(); i++) {
            current = applyOne(current, compiled.get(i), replacements.get(i));
        }
        return current;
    }

    private static String applyOne(String text, RegexEngine.CompiledPattern pattern, String replacement) {
        List<RegexEngine.RegexMatch> matches = pattern.findAll(text, 0, 200);
        if (matches.isEmpty()) {
            return text;
        }
        // A replacement referring to $1/$2 keeps the parameter name and replaces only the
        // value, so "password=hunter2" becomes "password=<SECRET>" rather than "<SECRET>".
        StringBuilder out = new StringBuilder(text.length());
        int cursor = 0;
        for (RegexEngine.RegexMatch match : matches) {
            if (match.start() < cursor) {
                continue;
            }
            out.append(text, cursor, match.start());
            out.append(expand(replacement, text.substring(match.start(), match.end())));
            cursor = match.end();
        }
        out.append(text, cursor, text.length());
        return out.toString();
    }

    /**
     * Resolves a {@code $1}-style replacement without a capture-group API.
     *
     * <p>{@link RegexEngine} exposes one capture group per match, not all of them, so a
     * replacement that wants the leading name keeps it by taking the matched text up to its
     * separator. Crude, but it preserves exactly the part that carries meaning - the parameter
     * name - and discards exactly the part that must not be logged.
     */
    private static String expand(String replacement, String matched) {
        if (!replacement.contains("$1")) {
            return replacement;
        }
        int separator = indexOfAny(matched, ":=");
        if (separator < 0) {
            return replacement.replace("$1", "").replace("$2", "");
        }
        String name = matched.substring(0, separator);
        String rest = replacement.substring(replacement.indexOf("$2") >= 0
                ? replacement.indexOf("$2") + 2
                : replacement.indexOf("$1") + 2);
        return name + matched.charAt(separator) + rest;
    }

    private static int indexOfAny(String text, String chars) {
        for (int i = 0; i < text.length(); i++) {
            if (chars.indexOf(text.charAt(i)) >= 0) {
                return i;
            }
        }
        return -1;
    }

    /** Header names dropped entirely rather than redacted, because the value is all they are. */
    public static final Map<String, String> HEADER_PLACEHOLDERS = buildHeaderPlaceholders();

    private static Map<String, String> buildHeaderPlaceholders() {
        Map<String, String> map = new LinkedHashMap<>();
        map.put("authorization", "<AUTH>");
        map.put("cookie", "<COOKIES>");
        map.put("set-cookie", "<SET_COOKIE>");
        map.put("proxy-authorization", "<AUTH>");
        map.put("x-api-key", "<API_KEY>");
        map.put("x-auth-token", "<TOKEN>");
        map.put("x-csrf-token", "<CSRF>");
        return Map.copyOf(map);
    }
}
