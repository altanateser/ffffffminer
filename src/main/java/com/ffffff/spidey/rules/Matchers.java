package com.ffffff.spidey.rules;

import com.ffffff.miner.core.RegexEngine;
import com.ffffff.spidey.model.Evidence;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.skill.Condition;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * The vocabulary a skill may use in its match block, and the compiler that turns a written
 * condition into something executable.
 *
 * <p>Declarative on purpose. Every verb below is a fixed, auditable operation over a request
 * or an endpoint, so a skill file - which is meant to be shared, forked and pasted from a
 * blog post - cannot execute code, cannot reach the filesystem and cannot make a network
 * call. The escape hatch, when a detector genuinely needs something this cannot express, is
 * a new verb here rather than a scripting engine in the jar.
 *
 * <p>Every regex is compiled through {@link RegexEngine}, which prefers RE2 and its
 * linear-time guarantee. That matters more for skills than for anything else in the
 * codebase: these patterns are written by users, run against attacker-influenced bodies,
 * and {@code Matcher.find()} cannot be interrupted once it starts backtracking.
 */
public final class Matchers {

    /** Only the first match is ever needed - conditions are existence tests. */
    private static final int FIRST_MATCH_ONLY = 1;

    /** A condition bound to an implementation. */
    @FunctionalInterface
    public interface Matcher {
        /** The evidence that satisfied this condition, or empty if it did not. */
        Optional<Evidence> test(MatchContext ctx);
    }

    /** Thrown for an unknown verb or an uncompilable pattern, naming the skill and condition. */
    public static final class UnknownVerbException extends IllegalArgumentException {
        UnknownVerbException(String message) {
            super(message);
        }
    }

    /** Every verb a skill may use. Surfaced in the Skills pane so authors can discover them. */
    public static final Set<String> VERBS = Set.of(
            "request.method",
            "request.path_matches",
            "request.content_type",
            "request.header",
            "request.body_matches",
            "request.has_param",
            "request.param_matches",
            "request.json_path_matches",
            "response.status",
            "response.header",
            "response.body_matches",
            "response.content_type",
            "endpoint.host_matches",
            "endpoint.authenticated",
            "endpoint.state_changing",
            "endpoint.is_static",
            "endpoint.has_placeholder",
            "endpoint.object_reference",
            "endpoint.saw_authz_boundary",
            "endpoint.tls",
            "response.reflects_param_in_html",
            "response.redirect_follows_param",
            "response.cookie_missing");

    private Matchers() {
    }

    public static Matcher compile(String skillId, Condition condition, RegexEngine engine) {
        String verb = condition.verb();
        String operand = condition.operand();
        String patternId = skillId + "/" + verb;

        return switch (verb) {
            case "request.method" -> ctx -> {
                Set<String> wanted = csvUpper(operand);
                return wanted.contains(ctx.template().method())
                        ? found(ctx, "request-line", ctx.template().method())
                        : Optional.empty();
            };

            case "request.path_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> {
                    // The templated path first, so a rule can target /users/{id} directly;
                    // then the real paths, so a rule can target a concrete literal that
                    // templating replaced.
                    var hit = firstMatch(pattern, ctx.template().templatePath());
                    if (hit.isPresent()) {
                        return found(ctx, "request-line", hit.get());
                    }
                    for (HttpExchange e : ctx.exemplars()) {
                        var m = firstMatch(pattern, e.pathAndQuery());
                        if (m.isPresent()) {
                            return Optional.of(new Evidence(e.id(), "request-line", m.get(), 0, 0));
                        }
                    }
                    return Optional.empty();
                };
            }

            case "request.content_type" -> ctx -> anyContains(
                    ctx.template().requestContentTypes(), operand)
                    .flatMap(v -> found(ctx, "request-header", "Content-Type: " + v));

            case "response.content_type" -> ctx -> anyContains(
                    ctx.template().responseContentTypes(), operand)
                    .flatMap(v -> found(ctx, "response-header", "Content-Type: " + v));

            case "request.header" -> headerMatcher(engine, patternId, operand, true);

            case "response.header" -> headerMatcher(engine, patternId, operand, false);

            case "request.body_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> bodyMatch(ctx, pattern, HttpExchange::requestBody, "request-body");
            }

            case "response.body_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> bodyMatch(ctx, pattern, HttpExchange::responseBody, "response-body");
            }

            case "request.has_param" -> ctx -> {
                Set<String> wanted = csvLower(operand);
                return names(ctx, "request-parameter", ctx.template().allParams(),
                        param -> wanted.contains(param.toLowerCase(Locale.ROOT)));
            };

            case "request.param_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> names(ctx, "request-parameter", ctx.template().allParams(),
                        param -> firstMatch(pattern, param).isPresent());
            }

            case "request.json_path_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> names(ctx, "request-json-field", ctx.template().jsonPaths(),
                        path -> firstMatch(pattern, path).isPresent());
            }

            case "response.status" -> ctx -> {
                for (Integer status : ctx.template().statuses()) {
                    if (statusMatches(operand, status)) {
                        return found(ctx, "status-line", String.valueOf(status));
                    }
                }
                return Optional.empty();
            };

            case "endpoint.host_matches" -> {
                var pattern = compilePattern(engine, patternId, operand);
                yield ctx -> firstMatch(pattern, ctx.template().host())
                        .flatMap(v -> found(ctx, "request-header", "Host: " + v));
            }

            case "endpoint.authenticated" ->
                    predicate(operand, ctx -> ctx.template().authenticated(), "authenticated");
            case "endpoint.state_changing" ->
                    predicate(operand, ctx -> ctx.template().stateChanging(), "state-changing");
            case "endpoint.is_static" ->
                    predicate(operand, ctx -> ctx.template().isStatic(), "static asset");
            case "endpoint.has_placeholder" ->
                    predicate(operand, ctx -> ctx.template().hasPlaceholder(), "templated segment");
            case "endpoint.object_reference" ->
                    predicate(operand, Matchers::hasObjectReference, "object reference in path");
            case "endpoint.saw_authz_boundary" ->
                    predicate(operand, ctx -> ctx.template().sawAuthzBoundary(), "401/403 observed");

            case "endpoint.tls" ->
                    predicate(operand, ctx -> ctx.template().tls(), "served over TLS");

            case "response.reflects_param_in_html" -> Matchers::reflectedInHtml;

            case "response.redirect_follows_param" -> Matchers::redirectFollowsParam;

            case "response.cookie_missing" -> {
                String attribute = operand.trim();
                if (!Set.of("secure", "httponly", "samesite").contains(attribute.toLowerCase(Locale.ROOT))) {
                    throw new UnknownVerbException("response.cookie_missing takes Secure, HttpOnly or SameSite, not '"
                            + operand + "' (skill '" + skillId + "')");
                }
                yield ctx -> cookieMissing(ctx, attribute);
            }

            default -> throw new UnknownVerbException(
                    "unknown verb '" + verb + "' in skill '" + skillId + "'. Known verbs: "
                            + VERBS.stream().sorted().toList());
        };
    }

    // ------------------------------------------------------------------ observational verbs

    /** Shortest value considered for reflection; shorter ones coincide with page text. */
    private static final int MIN_REFLECTED = 4;

    /**
     * A request parameter's value appears verbatim in an HTML response.
     *
     * <p>The observation that makes an XSS test worth running, made from traffic the tester
     * already has. Restricted to HTML responses because a value echoed in JSON is not an XSS
     * sink on its own, and to values that could not plausibly be page text by coincidence:
     * at least four characters, containing a letter.
     */
    private static Optional<Evidence> reflectedInHtml(MatchContext ctx) {
        for (HttpExchange e : ctx.exemplars()) {
            if (!e.responseContentType().toLowerCase(Locale.ROOT).contains("html") || e.responseBody().isEmpty()) {
                continue;
            }
            for (String[] pair : inputPairs(e)) {
                String value = pair[1];
                if (value.length() < MIN_REFLECTED || value.chars().noneMatch(Character::isLetter)) {
                    continue;
                }
                int at = e.responseBody().indexOf(value);
                if (at >= 0) {
                    return Optional.of(new Evidence(e.id(), "response-body",
                            pair[0] + "=" + value + " reflected", at, at + value.length()));
                }
            }
        }
        return Optional.empty();
    }

    /**
     * A redirect whose {@code Location} is a request parameter's value - the parameter decides
     * where the browser goes.
     *
     * <p>Only values that look like a destination count (a path, or something with a scheme),
     * so {@code ?lang=en} and a redirect to {@code /en/home} do not coincide into a finding.
     */
    private static Optional<Evidence> redirectFollowsParam(MatchContext ctx) {
        for (HttpExchange e : ctx.exemplars()) {
            if (e.status() < 300 || e.status() >= 400) {
                continue;
            }
            Optional<String> location = e.responseHeader("Location");
            if (location.isEmpty()) {
                continue;
            }
            for (String[] pair : inputPairs(e)) {
                String value = pair[1];
                boolean destination = value.startsWith("/") || value.contains("://") || value.startsWith("//");
                if (destination && value.length() >= 2 && location.get().contains(value)) {
                    return Optional.of(new Evidence(e.id(), "response-header",
                            "Location: " + location.get() + "  <-  " + pair[0] + "=" + value, 0, 0));
                }
            }
        }
        return Optional.empty();
    }

    /**
     * A session cookie is set without the given attribute.
     *
     * <p>Session-looking cookies only. An analytics cookie without HttpOnly is by design, and
     * reporting it buries the one cookie that matters. The name heuristic is deliberately
     * generous - sess, sid, token, auth, jwt, remember, login - because missing a real session
     * cookie is worse than one extra row.
     */
    private static Optional<Evidence> cookieMissing(MatchContext ctx, String attribute) {
        String wanted = attribute.toLowerCase(Locale.ROOT);
        for (HttpExchange e : ctx.exemplars()) {
            for (String cookie : e.responseHeaderValues("Set-Cookie")) {
                String[] parts = cookie.split(";");
                int eq = parts[0].indexOf('=');
                String name = (eq < 0 ? parts[0] : parts[0].substring(0, eq)).trim();
                if (!isSessionCookie(name)) {
                    continue;
                }
                boolean present = false;
                for (int i = 1; i < parts.length; i++) {
                    if (parts[i].trim().toLowerCase(Locale.ROOT).startsWith(wanted)) {
                        present = true;
                        break;
                    }
                }
                if (!present) {
                    return Optional.of(new Evidence(e.id(), "response-header",
                            "Set-Cookie: " + name + " (no " + attribute + ")", 0, 0));
                }
            }
        }
        return Optional.empty();
    }

    static boolean isSessionCookie(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        return n.contains("sess") || n.equals("sid") || n.endsWith("sid") || n.endsWith("_sid")
                || n.contains("token") || n.contains("auth") || n.contains("jwt")
                || n.contains("remember") || n.contains("login");
    }

    /** Query and form-body name/value pairs of one exchange, values decoded. */
    private static List<String[]> inputPairs(HttpExchange e) {
        List<String[]> out = new java.util.ArrayList<>();
        addPairs(out, e.query());
        if (e.requestContentType().toLowerCase(Locale.ROOT).contains("x-www-form-urlencoded")) {
            addPairs(out, e.requestBody());
        }
        return out;
    }

    private static void addPairs(List<String[]> out, String text) {
        if (text == null || text.isEmpty()) {
            return;
        }
        for (String pair : text.split("&")) {
            int eq = pair.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            out.add(new String[]{decode(pair.substring(0, eq)), decode(pair.substring(eq + 1))});
        }
    }

    private static String decode(String text) {
        try {
            return java.net.URLDecoder.decode(text, java.nio.charset.StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return text;
        }
    }

    // ------------------------------------------------------------------ verb helpers

    /**
     * True when a templated segment names something the caller chose.
     *
     * <p>{@code {date}} is templated but is not an object reference, so an archive route
     * does not become an IDOR candidate.
     */
    private static boolean hasObjectReference(MatchContext ctx) {
        boolean slug = false;
        for (String placeholder : ctx.template().placeholders()) {
            switch (placeholder) {
                case "{id}", "{uuid}", "{oid}", "{hash}", "{token}" -> {
                    return true;
                }
                case "{slug}" -> slug = true;
                default -> {
                    // {date} and anything added later that is not caller-chosen.
                }
            }
        }
        return slug && slugLooksLikeIdentifier(ctx);
    }

    /**
     * Whether a {@code {slug}} position holds identifiers rather than names.
     *
     * <p>A slug is whatever varied too much to be a route literal, which covers two different
     * things. Word slugs - {@code grey-tie}, {@code red-shoes}, {@code about-us} - name public
     * content, and there is no "another user's" grey-tie to swap to; flagging them buried the
     * real object references under catalogue pages. A value carrying a digit
     * ({@code ord-1029}, {@code a8f3c2x}) is the kind that identifies a record, and one such
     * value is enough. With no exemplar to look at, the old answer stands.
     */
    static boolean slugLooksLikeIdentifier(MatchContext ctx) {
        String[] template = com.ffffff.spidey.normalize.PathNormalizer.segments(ctx.template().templatePath());
        boolean looked = false;
        for (HttpExchange exchange : ctx.exemplars()) {
            String[] actual = com.ffffff.spidey.normalize.PathNormalizer.segments(exchange.path());
            if (actual.length != template.length) {
                continue;
            }
            for (int i = 0; i < template.length; i++) {
                if (!template[i].equals("{slug}")) {
                    continue;
                }
                looked = true;
                if (actual[i].chars().anyMatch(Character::isDigit)) {
                    return true;
                }
            }
        }
        return !looked;
    }

    /**
     * {@code Name} tests presence; {@code Name: regex} additionally tests the value.
     *
     * <p>Splitting on the first colon means a regex may itself contain colons, which
     * patterns for {@code Set-Cookie} and {@code Content-Security-Policy} invariably do.
     */
    private static Matcher headerMatcher(RegexEngine engine, String patternId, String operand, boolean request) {
        int colon = operand.indexOf(':');
        String headerName = (colon < 0 ? operand : operand.substring(0, colon)).trim();
        String valuePattern = colon < 0 ? null : operand.substring(colon + 1).trim();
        var pattern = valuePattern == null || valuePattern.isEmpty()
                ? null
                : compilePattern(engine, patternId + "/" + headerName, valuePattern);
        String where = request ? "request-header" : "response-header";

        return ctx -> {
            for (HttpExchange e : ctx.exemplars()) {
                // Every occurrence, not the first: Set-Cookie and friends repeat.
                List<String> values = request ? e.requestHeaderValues(headerName) : e.responseHeaderValues(headerName);
                for (String value : values) {
                    if (pattern == null || firstMatch(pattern, value).isPresent()) {
                        return Optional.of(new Evidence(e.id(), where, headerName + ": " + value, 0, 0));
                    }
                }
            }
            return Optional.empty();
        };
    }

    /** Most input names one condition records; past this the evidence line stops being readable. */
    static final int MAX_NAMES = 6;

    /** Separator between the names in a parameter condition's evidence. */
    public static final String NAME_SEPARATOR = ", ";

    /**
     * Every input that satisfies {@code test}, as one evidence line - {@code q, search} - or
     * nothing when none does.
     *
     * <p>All of them, not the first: an endpoint that takes both {@code q} and {@code search}
     * should have both tested, and a payload aimed at "the matched parameter" reads its
     * targets from this line.
     */
    private static Optional<Evidence> names(MatchContext ctx, String where, Set<String> inputs,
                                            java.util.function.Predicate<String> test) {
        List<String> hits = new java.util.ArrayList<>();
        for (String input : inputs) {
            if (test.test(input)) {
                hits.add(input);
                if (hits.size() == MAX_NAMES) {
                    break;
                }
            }
        }
        return hits.isEmpty() ? Optional.empty() : found(ctx, where, String.join(NAME_SEPARATOR, hits));
    }

    private static Optional<Evidence> bodyMatch(MatchContext ctx,
                                                RegexEngine.CompiledPattern pattern,
                                                Function<HttpExchange, String> body,
                                                String where) {
        for (HttpExchange e : ctx.exemplars()) {
            String text = body.apply(e);
            if (text.isEmpty()) {
                continue;
            }
            List<RegexEngine.RegexMatch> matches = pattern.findAll(text, 0, FIRST_MATCH_ONLY);
            if (!matches.isEmpty()) {
                RegexEngine.RegexMatch m = matches.get(0);
                return Optional.of(new Evidence(e.id(), where, m.value(), m.start(), m.end()));
            }
        }
        return Optional.empty();
    }

    /**
     * A boolean endpoint property. The operand is optional and defaults to {@code true}, so
     * {@code - endpoint.authenticated:} reads naturally as "must be authenticated".
     */
    private static Matcher predicate(String operand, java.util.function.Predicate<MatchContext> test, String label) {
        boolean expected = operand.isBlank() || Boolean.parseBoolean(operand.trim());
        return ctx -> test.test(ctx) == expected
                ? found(ctx, "endpoint", label + " = " + expected)
                : Optional.empty();
    }

    /**
     * Matches an exact status, a class such as {@code 4xx}, or a comma-separated mix.
     */
    private static boolean statusMatches(String operand, int status) {
        for (String part : operand.split(",")) {
            String token = part.trim().toLowerCase(Locale.ROOT);
            if (token.isEmpty()) {
                continue;
            }
            if (token.length() == 3 && token.endsWith("xx")) {
                if (Character.digit(token.charAt(0), 10) == status / 100) {
                    return true;
                }
            } else {
                try {
                    if (Integer.parseInt(token) == status) {
                        return true;
                    }
                } catch (NumberFormatException e) {
                    // A malformed status token matches nothing; the validator reports it.
                }
            }
        }
        return false;
    }

    private static Optional<String> anyContains(Set<String> haystack, String needle) {
        String lower = needle.toLowerCase(Locale.ROOT);
        for (String value : haystack) {
            if (value.toLowerCase(Locale.ROOT).contains(lower)) {
                return Optional.of(value);
            }
        }
        return Optional.empty();
    }

    private static Optional<String> firstMatch(RegexEngine.CompiledPattern pattern, String text) {
        if (text == null || text.isEmpty()) {
            return Optional.empty();
        }
        List<RegexEngine.RegexMatch> matches = pattern.findAll(text, 0, FIRST_MATCH_ONLY);
        return matches.isEmpty() ? Optional.empty() : Optional.of(matches.get(0).value());
    }

    private static Optional<Evidence> found(MatchContext ctx, String where, String snippet) {
        return Optional.of(new Evidence(ctx.representativeExchangeId(), where, snippet, 0, 0));
    }

    private static RegexEngine.CompiledPattern compilePattern(RegexEngine engine, String id, String regex) {
        try {
            return engine.compile(id, regex, 0);
        } catch (RuntimeException e) {
            throw new UnknownVerbException("cannot compile pattern in '" + id + "': " + e.getMessage());
        }
    }

    private static Set<String> csvUpper(String csv) {
        return Arrays.stream(csv.split(",")).map(String::trim)
                .filter(s -> !s.isEmpty()).map(s -> s.toUpperCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }

    private static Set<String> csvLower(String csv) {
        return Arrays.stream(csv.split(",")).map(String::trim)
                .filter(s -> !s.isEmpty()).map(s -> s.toLowerCase(Locale.ROOT))
                .collect(java.util.stream.Collectors.toUnmodifiableSet());
    }
}
