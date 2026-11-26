package com.ffffff.spidey.probe;

import com.ffffff.miner.core.Json;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Evidence;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Payload;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.Locale;
import java.util.Map;

/**
 * Expands one checklist item into the exact requests that would test it.
 *
 * <p><b>Every request is the observed request with exactly one value changed.</b> The first
 * version of this class built requests from the endpoint's URL instead, and it was wrong in a
 * way that produced confident false negatives: the session cookie and {@code Authorization}
 * header were dropped, so on any authenticated endpoint the baseline and every payload came back
 * with the same 401, and the runner reported "no response differed". It also sent
 * {@code /users/0} rather than the object actually browsed, and discarded every parameter except
 * the one under test. This is how Intruder works, and it is the only way the comparison means
 * anything.
 *
 * <p>Planning is separated from sending so the tester sees every request before any leaves the
 * machine. One payload into one insertion point per request, so a changed response implicates
 * exactly one thing.
 */
public final class AttackPlanner {

    /** A blast-radius guard, not a performance one. When it bites, the preview says so. */
    public static final int MAX_REQUESTS = 120;

    /** Where in the request a value can be substituted. */
    public enum Kind {
        QUERY("query parameter"),
        FORM("form field"),
        JSON("JSON field"),
        PATH("path segment"),
        FILENAME("upload filename");

        private final String label;

        Kind(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** One place a payload can go. {@code steps} locates a JSON field; {@code index} the rest. */
    public record InsertionPoint(Kind kind, String name, int index, List<Object> steps) {

        public InsertionPoint {
            steps = steps == null ? List.of() : List.copyOf(steps);
        }

        public String describe() {
            return kind.label() + " " + name;
        }
    }

    public record Plan(List<ProbeRequest> requests, ProbeRequest baseline, String warning) {

        public Plan {
            requests = requests == null ? List.of() : List.copyOf(requests);
            warning = warning == null ? "" : warning;
        }

        public boolean isEmpty() {
            return requests.isEmpty();
        }

        public int size() {
            return requests.size();
        }
    }

    /**
     * A field to add to a JSON object, as mass-assignment skills write it: {@code "role": "admin"}.
     *
     * <p>Parsed by hand rather than by regex. spidEy routes every pattern through RE2, and the
     * three shapes recognised here are simple enough that a character scan is clearer anyway.
     */
    /**
     * A payload that is a request header to send, written {@code Origin: https://x.example}.
     *
     * <p>Without this, a CORS payload was treated as a value and pasted into every query
     * parameter - a request that tested nothing. Only headers a test would set are recognised,
     * so a value that merely contains a colon ({@code http://...}, {@code javascript:...})
     * is never mistaken for one. Host is not among them: the transport always writes Host from
     * the real target, so a Host payload stays a manual step.
     */
    public record HeaderPayload(String name, String value) {

        private static final Set<String> NAMES = Set.of(
                "origin", "referer", "cookie", "authorization", "content-type", "accept",
                "user-agent", "forwarded");

        public static HeaderPayload parse(String payload) {
            String text = payload.strip();
            int colon = text.indexOf(':');
            if (colon <= 0 || colon == text.length() - 1) {
                return null;
            }
            String name = text.substring(0, colon).strip();
            String value = text.substring(colon + 1).strip();
            if (name.isEmpty() || value.isEmpty()) {
                return null;
            }
            for (int i = 0; i < name.length(); i++) {
                char c = name.charAt(i);
                if (!(Character.isLetterOrDigit(c) || c == '-')) {
                    return null;
                }
            }
            String lower = name.toLowerCase(Locale.ROOT);
            return NAMES.contains(lower) || lower.startsWith("x-") ? new HeaderPayload(name, value) : null;
        }
    }

    record Member(String name, String value) {

        static Member parse(String payload) {
            String text = payload.strip();
            if (text.length() < 4 || text.charAt(0) != '"') {
                return null;
            }
            int close = text.indexOf('"', 1);
            if (close < 2 || close > 65) {
                return null;
            }
            int colon = close + 1;
            while (colon < text.length() && text.charAt(colon) == ' ') {
                colon++;
            }
            if (colon >= text.length() || text.charAt(colon) != ':') {
                return null;
            }
            String value = text.substring(colon + 1).strip();
            return value.isEmpty() ? null : new Member(text.substring(1, close), value);
        }
    }

    private AttackPlanner() {
    }

    /**
     * Plans the requests for one item.
     *
     * @param exemplar the request actually observed for this endpoint. Without one there is
     *                 nothing faithful to replay, so nothing is planned.
     */
    public static Plan plan(ChecklistItem item, EndpointTemplate endpoint, HttpExchange exemplar) {
        return plan(item, endpoint, exemplar, Set.of());
    }

    /**
     * Plans the requests for one item, knowing which inputs made its skill match.
     *
     * @param matched the parameter names, JSON paths and path placeholders the skill's
     *                conditions fired on ({@link #matchedInputs}). A payload whose
     *                {@code where} is "the matched parameter" goes only into these.
     */
    public static Plan plan(ChecklistItem item, EndpointTemplate endpoint, HttpExchange exemplar,
                            Set<String> matched) {
        if (exemplar == null) {
            return new Plan(List.of(), null, "No example request was retained for this endpoint. "
                    + "Run \"Analyze history\" so there is a real request to replay.");
        }

        ProbeRequest baseline = new ProbeRequest("baseline", endpoint.key(), exemplar.method(),
                exemplar.origin(), exemplar.pathAndQuery(), headersOf(exemplar),
                exemplar.requestBody(), "baseline: the observed request, unchanged");

        boolean bodyTruncated = exemplar.requestBody().length() >= HttpExchange.BODY_HEAD_LIMIT;
        List<InsertionPoint> points = insertionPoints(endpoint, exemplar, bodyTruncated);
        List<Payload> payloads = item.payloads().stream()
                .filter(p -> !p.value().isBlank() && !isInstruction(p.value()))
                .toList();

        if (payloads.isEmpty()) {
            return new Plan(List.of(), baseline, "This item carries no payload that can be sent "
                    + "automatically. Its payloads describe manual steps.");
        }

        List<ProbeRequest> out = new ArrayList<>();
        int skipped = 0;
        int unchanged = 0;
        int wanted = 0;
        java.util.Set<String> notHere = new java.util.LinkedHashSet<>();
        java.util.Set<String> notMatched = new java.util.LinkedHashSet<>();

        // Headers to set: one request each, the observed request with that header replaced.
        boolean multipart = exemplar.requestContentType().toLowerCase(Locale.ROOT).contains("multipart");
        for (Payload payload : payloads) {
            HeaderPayload header = HeaderPayload.parse(payload.value());
            if (header == null) {
                continue;
            }
            wanted++;
            // A placeholder needs a human; on an upload a Content-Type means the file part's,
            // and replacing the request's would break the body rather than test anything.
            if (hasHumanPlaceholder(header.value())
                    || (multipart && header.name().equalsIgnoreCase("content-type"))) {
                skipped++;
                continue;
            }
            if (out.size() < MAX_REQUESTS) {
                out.add(withHeader(item, exemplar, endpoint, header, label(payload)));
            }
        }

        // Fields to add to a JSON object: one request each, independent of insertion points.
        boolean jsonObjectBody = !bodyTruncated && isJsonObject(exemplar);
        for (Payload payload : payloads) {
            if (HeaderPayload.parse(payload.value()) != null) {
                continue;
            }
            Member member = Member.parse(payload.value());
            if (member == null) {
                continue;
            }
            wanted++;
            if (!jsonObjectBody) {
                skipped++;
                continue;
            }
            if (out.size() < MAX_REQUESTS) {
                out.add(withBody(item, exemplar, endpoint, addMember(exemplar.requestBody(),
                                member.name(), member.value()),
                        label(payload) + " added to the JSON body"));
            }
        }

        for (InsertionPoint point : points) {
            for (Payload payload : payloads) {
                if (Member.parse(payload.value()) != null || HeaderPayload.parse(payload.value()) != null) {
                    continue;
                }
                List<InsertionPoint> places = placesFor(payload, points, matched);
                if (places.isEmpty()) {
                    (followsMatch(payload) ? notMatched : notHere).add(payload.name());
                    continue;
                }
                if (!places.contains(point)) {
                    continue;
                }
                wanted++;
                String current = currentValue(point, exemplar);
                String value = resolve(payload.value(), current);
                if (value == null) {
                    skipped++;
                    continue;
                }
                // Putting back the value that is already there is the baseline again.
                if (value.equals(current)) {
                    unchanged++;
                    continue;
                }
                if (out.size() >= MAX_REQUESTS) {
                    continue;
                }
                ProbeRequest request = substitute(item, endpoint, exemplar, point, value,
                        label(payload) + " into " + point.describe());
                if (request != null) {
                    request = withPayload(request, value);
                }
                if (request != null) {
                    out.add(request);
                }
            }
        }

        List<String> notes = new ArrayList<>();
        if (points.isEmpty() && out.isEmpty()) {
            notes.add("This endpoint has no parameters to insert into. "
                    + "Send it to Repeater and place the payload by hand.");
        }
        if (!notHere.isEmpty()) {
            notes.add(notHere.size() + " payload" + (notHere.size() == 1 ? " names a parameter" : "s name parameters")
                    + " this request does not have, and " + (notHere.size() == 1 ? "was" : "were") + " left out: "
                    + String.join(", ", notHere) + ".");
        }
        if (!notMatched.isEmpty()) {
            notes.add(notMatched.size() + " payload" + (notMatched.size() == 1 ? " goes" : "s go")
                    + " into the parameter that made the skill match, and none of this request's parameters"
                    + " did, so " + (notMatched.size() == 1 ? "it was" : "they were") + " left out: "
                    + String.join(", ", notMatched) + ".");
        }
        if (unchanged > 0) {
            notes.add(unchanged + " payload/position combination" + (unchanged == 1 ? "" : "s")
                    + " would have sent the value already there, and " + (unchanged == 1 ? "was" : "were")
                    + " left out.");
        }
        if (wanted > MAX_REQUESTS + skipped + unchanged) {
            notes.add("Capped at " + MAX_REQUESTS + " requests; "
                    + (wanted - skipped - unchanged - MAX_REQUESTS) + " combinations were not planned.");
        }
        if (skipped > 0) {
            notes.add(skipped + " payload/position combinations need a human (a placeholder to "
                    + "fill in, or a value that does not fit that position) and were left out.");
        }
        if (bodyTruncated) {
            notes.add("The observed body was larger than the retained head, so the body was not "
                    + "used as an insertion point. Replaying a truncated body would corrupt it.");
        }
        return new Plan(out, baseline, String.join(" ", notes));
    }

    // ------------------------------------------------------------------ insertion points

    /** Every place in the observed request that a value can go, in a stable order. */
    public static List<InsertionPoint> insertionPoints(EndpointTemplate endpoint, HttpExchange exemplar,
                                                       boolean skipBody) {
        List<InsertionPoint> out = new ArrayList<>();

        // Names decoded, as the matchers see them: filter%5Bstatus%5D is filter[status].
        List<String[]> query = pairs(exemplar.query());
        for (int i = 0; i < query.size(); i++) {
            out.add(new InsertionPoint(Kind.QUERY, urlDecode(query.get(i)[0]), i, null));
        }

        // Path segments the normalizer templated are the object references. Only those - a
        // payload in a route literal tests nothing.
        String[] templateSegments = splitPath(endpoint.templatePath());
        String[] observedSegments = splitPath(exemplar.path());
        if (templateSegments.length == observedSegments.length) {
            for (int i = 0; i < templateSegments.length; i++) {
                if (templateSegments[i].startsWith("{") && templateSegments[i].endsWith("}")) {
                    out.add(new InsertionPoint(Kind.PATH, templateSegments[i], i, null));
                }
            }
        }

        if (skipBody || exemplar.requestBody().isEmpty()) {
            return out;
        }
        String contentType = exemplar.requestContentType().toLowerCase(Locale.ROOT);
        if (contentType.contains("x-www-form-urlencoded")) {
            List<String[]> form = pairs(exemplar.requestBody());
            for (int i = 0; i < form.size(); i++) {
                out.add(new InsertionPoint(Kind.FORM, urlDecode(form.get(i)[0]), i, null));
            }
        } else if (contentType.contains("json") || isJsonObject(exemplar)) {
            try {
                collectLeaves(Json.read(exemplar.requestBody()), new ArrayList<>(), out, 0);
            } catch (RuntimeException e) {
                // Not JSON after all; no body insertion points.
            }
        } else if (contentType.contains("multipart/form-data")
                && exemplar.requestBody().toLowerCase(Locale.ROOT).contains("filename=\"")) {
            out.add(new InsertionPoint(Kind.FILENAME, "filename", 0, null));
        }
        return out;
    }

    private static void collectLeaves(Object node, List<Object> steps, List<InsertionPoint> out, int depth) {
        if (depth > 12 || out.size() > 200) {
            return;
        }
        if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                List<Object> next = new ArrayList<>(steps);
                next.add(String.valueOf(e.getKey()));
                collectLeaves(e.getValue(), next, out, depth + 1);
            }
        } else if (node instanceof List<?> list) {
            // The first element stands for the array, as everywhere else in spidEy.
            if (!list.isEmpty()) {
                List<Object> next = new ArrayList<>(steps);
                next.add(0);
                collectLeaves(list.get(0), next, out, depth + 1);
            }
        } else if (!steps.isEmpty()) {
            out.add(new InsertionPoint(Kind.JSON, displayPath(steps), 0, steps));
        }
    }

    private static String displayPath(List<Object> steps) {
        StringBuilder out = new StringBuilder();
        for (Object step : steps) {
            if (step instanceof Integer) {
                out.append("[]");
            } else {
                if (out.length() > 0) {
                    out.append('.');
                }
                out.append(step);
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ substitution

    private static ProbeRequest substitute(ChecklistItem item, EndpointTemplate endpoint,
                                           HttpExchange exemplar, InsertionPoint point,
                                           String value, String reason) {
        String reasonText = item.title() + " — " + reason;
        switch (point.kind()) {
            case QUERY -> {
                String query = replacePair(exemplar.query(), point.index(), urlEncode(value));
                return new ProbeRequest(item.testId(), endpoint.key(), exemplar.method(),
                        exemplar.origin(), exemplar.path() + "?" + query, headersOf(exemplar),
                        exemplar.requestBody(), reasonText);
            }
            case FORM -> {
                return withBody(item, exemplar, endpoint,
                        replacePair(exemplar.requestBody(), point.index(), urlEncode(value)), reason);
            }
            case JSON -> {
                String body = setJson(exemplar.requestBody(), point.steps(), value);
                return body == null ? null : withBody(item, exemplar, endpoint, body, reason);
            }
            case FILENAME -> {
                return withBody(item, exemplar, endpoint,
                        replaceFilename(exemplar.requestBody(), value), reason);
            }
            case PATH -> {
                String[] segments = splitPath(exemplar.path());
                segments[point.index()] = pathEncode(value);
                String path = "/" + String.join("/", segments);
                String query = exemplar.query().isEmpty() ? "" : "?" + exemplar.query();
                return new ProbeRequest(item.testId(), endpoint.key(), exemplar.method(),
                        exemplar.origin(), path + query, headersOf(exemplar),
                        exemplar.requestBody(), reasonText);
            }
            default -> {
                return null;
            }
        }
    }

    /**
     * The insertion points a payload belongs in, read from its {@code where}.
     *
     * <p>Without this every payload went everywhere: a filename trick was also put in the
     * {@code {id}} path segment, where it can only ever earn a 404 - doubling the requests and
     * filling the results with differences that mean nothing. A {@code where} naming a kind of
     * place - "filename", "path segment", "query parameter q", "JSON field", "form field" -
     * narrows it, to the named parameter when one is given.
     *
     * <p>A named parameter the request does not have returns nothing: the payload was written
     * for that parameter, and sending it into whatever else is there (a {@code search} probe
     * into {@code q} and {@code page}) is noise at best. A {@code where} that names no kind, or a
     * kind this request does not have, leaves every point open rather than lose the payload.
     */
    static List<InsertionPoint> placesFor(Payload payload, List<InsertionPoint> points) {
        return placesFor(payload, points, Set.of());
    }

    /**
     * As {@link #placesFor(Payload, List)}, with "the matched parameter" resolved against the
     * inputs the skill matched on.
     *
     * <p>A skill that matches any of {@code search, q, query, keyword} cannot name the one this
     * request has. "The matched parameter" says: whichever one it was. A JSON object path
     * covers the fields inside it, so a matched {@code filter} object takes {@code filter.status}.
     */
    static List<InsertionPoint> placesFor(Payload payload, List<InsertionPoint> points, Set<String> matched) {
        String where = payload.where().toLowerCase(Locale.ROOT);
        if (followsMatch(payload)) {
            return points.stream().filter(p -> isMatched(p.name(), matched)).toList();
        }
        Kind kind = where.contains("filename") ? Kind.FILENAME
                : where.contains("path segment") ? Kind.PATH
                : where.contains("query parameter") ? Kind.QUERY
                : where.contains("form field") ? Kind.FORM
                : where.contains("json field") || where.contains("json body field") ? Kind.JSON
                : null;
        if (kind == null) {
            return points;
        }
        List<InsertionPoint> ofKind = points.stream().filter(p -> p.kind() == kind).toList();
        if (ofKind.isEmpty()) {
            return points;
        }
        String named = nameAfter(where, switch (kind) {
            case QUERY -> "query parameter";
            case FORM -> "form field";
            case JSON -> "field";
            default -> null;
        });
        if (named != null) {
            return ofKind.stream()
                    .filter(p -> p.name().equalsIgnoreCase(named) || p.name().toLowerCase(Locale.ROOT).endsWith("." + named))
                    .toList();
        }
        return ofKind;
    }

    /** Whether a payload's {@code where} says "the matched parameter" rather than naming one. */
    static boolean followsMatch(Payload payload) {
        String where = payload.where().toLowerCase(Locale.ROOT);
        return where.contains("matched parameter") || where.contains("matched input");
    }

    private static boolean isMatched(String point, Set<String> matched) {
        for (String name : matched) {
            if (point.equalsIgnoreCase(name)
                    || point.regionMatches(true, 0, name + ".", 0, name.length() + 1)
                    || point.regionMatches(true, 0, name + "[]", 0, name.length() + 2)) {
                return true;
            }
        }
        return false;
    }

    /**
     * The inputs a surface's evidence says the skill matched on: parameter names, JSON paths
     * and path placeholders such as {@code {id}}.
     *
     * <p>Read back from the evidence the matchers recorded, and kept only when the endpoint
     * really has that input - so a body excerpt that happens to look like {@code a=b} is not
     * taken for a parameter.
     */
    public static Set<String> matchedInputs(EndpointTemplate endpoint, List<Evidence> evidence) {
        Set<String> out = new java.util.LinkedHashSet<>();
        if (endpoint == null || evidence == null) {
            return out;
        }
        Set<String> params = endpoint.allParams();
        for (Evidence e : evidence) {
            String snippet = e.snippet();
            switch (e.where()) {
                // "q" or, when several matched, "q, search".
                case "request-parameter", "request-json-field" -> {
                    if (params.contains(snippet)) {
                        out.add(snippet);
                        continue;
                    }
                    for (String name : snippet.split(com.ffffff.spidey.rules.Matchers.NAME_SEPARATOR)) {
                        if (params.contains(name)) {
                            out.add(name);
                        }
                    }
                }
                // JSON paths were recorded as request-body before they had their own label.
                case "request-body" -> {
                    if (endpoint.jsonPaths().contains(snippet)) {
                        out.add(snippet);
                    }
                }
                // "name=value reflected"
                case "response-body" -> {
                    int eq = snippet.indexOf('=');
                    if (eq > 0 && (snippet.endsWith(" reflected") || snippet.endsWith("…"))
                            && params.contains(snippet.substring(0, eq))) {
                        out.add(snippet.substring(0, eq));
                    }
                }
                // "Location: ...  <-  name=value"
                case "response-header" -> {
                    int arrow = snippet.lastIndexOf("  <-  ");
                    if (arrow >= 0) {
                        String pair = snippet.substring(arrow + 6);
                        int eq = pair.indexOf('=');
                        if (eq > 0 && params.contains(pair.substring(0, eq))) {
                            out.add(pair.substring(0, eq));
                        }
                    }
                }
                // A path condition that matched a templated segment, such as /{id}.
                case "request-line" -> {
                    for (String placeholder : endpoint.placeholders()) {
                        if (snippet.contains(placeholder)) {
                            out.add(placeholder);
                        }
                    }
                }
                default -> {
                    // Headers, status and predicates name no input.
                }
            }
        }
        return out;
    }

    /**
     * The parameter named after {@code label} in {@code text}, or null if none is named.
     *
     * <p>Only a quoted word, or a word that ends the phrase, counts - so "query parameter q" and
     * "query parameter 'sort'" name a parameter, and "the query parameter that carries the URL"
     * does not. A wrong name would now drop the payload, so a guess is worse than none.
     */
    static String nameAfter(String text, String label) {
        if (label == null) {
            return null;
        }
        int at = text.indexOf(label);
        if (at < 0) {
            return null;
        }
        String rest = text.substring(at + label.length()).strip();
        boolean quoted = !rest.isEmpty() && (rest.charAt(0) == '\'' || rest.charAt(0) == '"' || rest.charAt(0) == '`');
        int i = quoted ? 1 : 0;
        StringBuilder name = new StringBuilder();
        for (; i < rest.length(); i++) {
            char c = rest.charAt(i);
            // @ and $ start real JSON keys: @type, $type - the type markers deserializers read.
            if (Character.isLetterOrDigit(c) || "_-.[]@$".indexOf(c) >= 0) {
                name.append(c);
            } else {
                break;
            }
        }
        String out = name.toString();
        while (out.endsWith(".")) {
            out = out.substring(0, out.length() - 1);
        }
        if (out.isEmpty()) {
            return null;
        }
        if (quoted) {
            return out;
        }
        String after = rest.substring(Math.min(rest.length(), i)).strip();
        boolean endsPhrase = after.isEmpty() || ",;:()".indexOf(after.charAt(0)) >= 0
                || (after.charAt(0) == '.' && after.length() == 1);
        return endsPhrase ? out : null;
    }

    /**
     * Every value the observed request already carries at a place a payload could go.
     *
     * <p>Used to drop model suggestions that only repeat the request back - a login test
     * answered with the user name and password it was shown is not a payload.
     */
    public static java.util.Set<String> observedValues(EndpointTemplate endpoint, HttpExchange exemplar) {
        java.util.Set<String> out = new java.util.HashSet<>();
        if (exemplar == null) {
            return out;
        }
        boolean truncated = exemplar.requestBody().length() >= HttpExchange.BODY_HEAD_LIMIT;
        for (InsertionPoint point : insertionPoints(endpoint, exemplar, truncated)) {
            String value = currentValue(point, exemplar);
            if (value != null && !value.isBlank()) {
                out.add(value.strip());
            }
        }
        return out;
    }

    /** Marker in a request's reason for a payload that can change or delete data. */
    public static final String DESTRUCTIVE = " (destructive)";

    /**
     * The payload's name as it appears in a request's reason, marked when it is destructive -
     * so the confirmation that lists the requests says which ones can change data.
     */
    private static String label(Payload payload) {
        return payload.destructive() ? payload.name() + DESTRUCTIVE : payload.name();
    }

    /** The observed request with one header set, replacing any copy of it whatever its case. */
    private static ProbeRequest withHeader(ChecklistItem item, HttpExchange exemplar, EndpointTemplate endpoint,
                                           HeaderPayload header, String payloadName) {
        Map<String, String> headers = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : headersOf(exemplar).entrySet()) {
            if (!entry.getKey().equalsIgnoreCase(header.name())) {
                headers.put(entry.getKey(), entry.getValue());
            }
        }
        headers.put(header.name(), header.value());
        return new ProbeRequest(item.testId(), endpoint.key(), exemplar.method(), exemplar.origin(),
                exemplar.pathAndQuery(), headers, exemplar.requestBody(),
                item.title() + " — " + payloadName + " sent as the " + header.name() + " header",
                header.value());
    }

    private static ProbeRequest withPayload(ProbeRequest r, String value) {
        return new ProbeRequest(r.probeId(), r.endpointKey(), r.method(), r.origin(), r.path(), r.headers(),
                r.body(), r.reason(), value);
    }

    private static ProbeRequest withBody(ChecklistItem item, HttpExchange exemplar,
                                         EndpointTemplate endpoint, String body, String reason) {
        return new ProbeRequest(item.testId(), endpoint.key(), exemplar.method(),
                exemplar.origin(), exemplar.pathAndQuery(), headersOf(exemplar), body,
                item.title() + " — " + reason);
    }

    /** The value currently at an insertion point, for payloads defined relative to it. */
    private static String currentValue(InsertionPoint point, HttpExchange exemplar) {
        return switch (point.kind()) {
            case QUERY -> valueAt(pairs(exemplar.query()), point.index());
            case FORM -> valueAt(pairs(exemplar.requestBody()), point.index());
            case PATH -> {
                String[] segments = splitPath(exemplar.path());
                yield point.index() < segments.length ? segments[point.index()] : "";
            }
            case JSON -> {
                try {
                    Object node = Json.read(exemplar.requestBody());
                    for (Object step : point.steps()) {
                        node = step instanceof Integer i ? ((List<?>) node).get(i) : ((Map<?, ?>) node).get(step);
                    }
                    yield node == null ? "" : String.valueOf(node);
                } catch (RuntimeException e) {
                    yield "";
                }
            }
            case FILENAME -> "";
        };
    }

    /**
     * Turns a skill payload into the value to send at a position, or null if it cannot go there.
     *
     * <p>{@code id+1} is resolved against the observed id - only meaningful where that is a
     * number. A payload carrying a {@code {placeholder}} needs a human to fill it in.
     */
    static String resolve(String payload, String current) {
        String text = payload.strip();
        if (text.length() > 3 && text.startsWith("id") && (text.charAt(2) == '+' || text.charAt(2) == '-')
                && isDigits(text.substring(3).strip())) {
            try {
                long base = Long.parseLong(current.strip());
                long delta = Long.parseLong(text.substring(3).strip());
                return String.valueOf(text.charAt(2) == '+' ? base + delta : base - delta);
            } catch (NumberFormatException e) {
                return null;
            }
        }
        if (hasHumanPlaceholder(payload)) {
            return null;
        }
        return payload;
    }

    /** A {@code {lowercase_word}} placeholder a human has to fill in, such as {@code {victim}}. */
    static boolean hasHumanPlaceholder(String text) {
        int open = text.indexOf('{');
        while (open >= 0) {
            int close = text.indexOf('}', open + 1);
            if (close < 0) {
                return false;
            }
            String inner = text.substring(open + 1, close);
            if (inner.length() >= 2 && inner.length() <= 20 && inner.chars().allMatch(
                    c -> (c >= 'a' && c <= 'z') || c == '_')) {
                return true;
            }
            open = text.indexOf('{', open + 1);
        }
        return false;
    }

    private static boolean isDigits(String text) {
        if (text.isEmpty() || text.length() > 6) {
            return false;
        }
        for (int i = 0; i < text.length(); i++) {
            if (text.charAt(i) < '0' || text.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    /**
     * Sets a JSON field, typed when the payload is a JSON literal.
     *
     * <p>{@code 0} into a price goes in as the number 0, not the string "0" - a type check the
     * server performs is not the vulnerability being tested.
     */
    private static String setJson(String body, List<Object> steps, String value) {
        try {
            Object root = Json.read(body);
            Object parent = root;
            for (int i = 0; i < steps.size() - 1; i++) {
                Object step = steps.get(i);
                parent = step instanceof Integer idx ? ((List<?>) parent).get(idx) : ((Map<?, ?>) parent).get(step);
            }
            Object last = steps.get(steps.size() - 1);
            Object typed = literal(value);
            if (last instanceof Integer idx) {
                @SuppressWarnings("unchecked")
                List<Object> list = (List<Object>) parent;
                list.set(idx, typed);
            } else {
                @SuppressWarnings("unchecked")
                Map<String, Object> map = (Map<String, Object>) parent;
                map.put(String.valueOf(last), typed);
            }
            return Json.writeCompact(root);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String addMember(String body, String name, String rawValue) {
        Object root = Json.read(body);
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) root;
        Object value;
        try {
            value = Json.read(rawValue);
        } catch (RuntimeException e) {
            value = rawValue;
        }
        map.put(name, value);
        return Json.writeCompact(map);
    }

    private static Object literal(String value) {
        String trimmed = value.trim();
        // {"$ne": null} must arrive as an object, or a NoSQL operator test becomes a string
        // comparison and proves nothing.
        if ((trimmed.startsWith("{") && trimmed.endsWith("}")) || (trimmed.startsWith("[") && trimmed.endsWith("]"))) {
            try {
                return Json.read(trimmed);
            } catch (RuntimeException e) {
                return value;
            }
        }
        if (trimmed.equals("true") || trimmed.equals("false") || trimmed.equals("null")
                || isNumberLiteral(trimmed)) {
            try {
                return Json.read(trimmed);
            } catch (RuntimeException e) {
                return value;
            }
        }
        return value;
    }

    /** {@code -12}, {@code 0}, {@code 49.99} - a plain JSON number, nothing more exotic. */
    private static boolean isNumberLiteral(String text) {
        int i = text.startsWith("-") ? 1 : 0;
        int digits = 0;
        boolean dot = false;
        for (; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c >= '0' && c <= '9') {
                digits++;
            } else if (c == '.' && !dot && digits > 0) {
                dot = true;
            } else {
                return false;
            }
        }
        return digits > 0 && digits <= 18 && !text.endsWith(".");
    }

    private static boolean isJsonObject(HttpExchange exchange) {
        String body = exchange.requestBody().strip();
        if (!body.startsWith("{")) {
            return false;
        }
        try {
            return Json.read(body) instanceof Map;
        } catch (RuntimeException e) {
            return false;
        }
    }

    /**
     * True for a payload that is prose telling a human what to do, such as
     * "(remove the Authorization header)". Sending that literal string would be nonsense.
     */
    public static boolean isInstruction(String value) {
        String trimmed = value.strip();
        return trimmed.startsWith("(") && trimmed.endsWith(")");
    }

    // ------------------------------------------------------------------ text helpers

    private static Map<String, String> headersOf(HttpExchange exchange) {
        Map<String, String> out = new LinkedHashMap<>();
        for (Header header : exchange.requestHeaders()) {
            out.putIfAbsent(header.name(), header.value());
        }
        return out;
    }

    /** {@code a=1&b=2} into ordered name/value pairs, values left encoded. */
    private static List<String[]> pairs(String text) {
        List<String[]> out = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return out;
        }
        for (String pair : text.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            out.add(eq < 0 ? new String[]{pair, ""} : new String[]{pair.substring(0, eq), pair.substring(eq + 1)});
        }
        return out;
    }

    private static String valueAt(List<String[]> pairs, int index) {
        return index < pairs.size() ? urlDecode(pairs.get(index)[1]) : "";
    }

    /** Replaces one pair's value, leaving every other pair byte-for-byte as observed. */
    private static String replacePair(String text, int index, String encodedValue) {
        List<String[]> pairs = pairs(text);
        StringBuilder out = new StringBuilder(text.length() + encodedValue.length());
        for (int i = 0; i < pairs.size(); i++) {
            if (i > 0) {
                out.append('&');
            }
            out.append(pairs.get(i)[0]).append('=').append(i == index ? encodedValue : pairs.get(i)[1]);
        }
        return out.toString();
    }

    private static String replaceFilename(String body, String value) {
        int at = body.toLowerCase(Locale.ROOT).indexOf("filename=\"");
        if (at < 0) {
            return body;
        }
        int start = at + "filename=\"".length();
        int end = body.indexOf('"', start);
        if (end < 0) {
            return body;
        }
        return body.substring(0, start) + value.replace("\"", "%22").replace("\r", "").replace("\n", "")
                + body.substring(end);
    }

    private static String[] splitPath(String path) {
        String trimmed = path.startsWith("/") ? path.substring(1) : path;
        return trimmed.isEmpty() ? new String[0] : trimmed.split("/", -1);
    }

    private static String urlEncode(String value) {
        StringBuilder out = new StringBuilder(value.length() + 16);
        for (byte b : value.getBytes(StandardCharsets.UTF_8)) {
            int c = b & 0xff;
            boolean unreserved = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
                    || (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.' || c == '~';
            if (unreserved) {
                out.append((char) c);
            } else {
                out.append('%').append(Character.toUpperCase(Character.forDigit(c >> 4, 16)))
                        .append(Character.toUpperCase(Character.forDigit(c & 0xf, 16)));
            }
        }
        return out.toString();
    }

    /** Like {@link #urlEncode} but a path segment keeps nothing that would end it. */
    private static String pathEncode(String value) {
        return urlEncode(value);
    }

    private static String urlDecode(String text) {
        try {
            return java.net.URLDecoder.decode(text, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return text;
        }
    }
}
