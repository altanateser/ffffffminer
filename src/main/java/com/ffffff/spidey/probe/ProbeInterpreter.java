package com.ffffff.spidey.probe;

import com.ffffff.miner.core.Json;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Ids;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.Source;
import com.ffffff.spidey.rules.AnalysisResult;

import java.net.URI;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Reads safe-probe responses back into the checklist.
 *
 * <p>Probes ask questions; this decides what the answers prove, and only what they prove. A
 * response that <em>demonstrates</em> an item's claim confirms it; one that <em>refutes</em> it
 * marks it not applicable; anything in between leaves the item alone and at most adds a note.
 * The distinction matters because a wrong automatic verdict is worse than none - it closes an
 * item the tester will never look at again.
 *
 * <p>Two traps are handled explicitly rather than left to luck:
 *
 * <ul>
 *   <li><b>Single-page apps answer 200 to everything.</b> A 200 on {@code /.env} that is the
 *       application's HTML shell is not an exposed file. Every path probe is judged on the
 *       <em>shape</em> of its body - an env file looks like {@code KEY=value}, a git HEAD like
 *       {@code ref: refs/...} - never on its status alone.
 *   <li><b>{@code {__typename}} is not introspection.</b> It answers even with introspection
 *       disabled; only the schema query can confirm or refute that item.
 * </ul>
 *
 * <p>Verdicts never override the tester: they are applied only to items still at TODO.
 */
public final class ProbeInterpreter {

    /** Path probes whose positive answers become traffic, so the skills can see them. */
    private static final Set<String> EVIDENCE_PROBES = Set.of(
            "git-head", "dotenv", "openapi-json", "swagger-json", "springdoc",
            "actuator", "sourcemap", "robots");

    /** Most undocumented endpoints listed in one lead; the rest are counted. */
    private static final int MAX_LISTED = 40;

    /** A conclusion about one existing checklist item. {@code status} null means note only. */
    public record Verdict(String endpointKey, String skillId, String testId, ItemStatus status, String note) {

        public String itemId() {
            return ChecklistItem.idFor(endpointKey, skillId, testId);
        }
    }

    /**
     * @param verdicts conclusions about items the skills produced
     * @param leads    new items for facts no skill item covers - an endpoint the API documents but
     *                 the tester never visited, a disallowed path worth a look
     */
    public record Interpretation(List<Verdict> verdicts, List<ChecklistItem> leads, List<String> log) {

        public Interpretation {
            verdicts = verdicts == null ? List.of() : List.copyOf(verdicts);
            leads = leads == null ? List.of() : List.copyOf(leads);
            log = log == null ? List.of() : List.copyOf(log);
        }
    }

    private ProbeInterpreter() {
    }

    // ------------------------------------------------------------------ step 1: evidence

    /**
     * Positive path-probe answers, as exchanges to add to the corpus.
     *
     * <p>Fed back as traffic so the existing skills recognise them - {@code exposed-files}
     * already knows what {@code /.git/HEAD} means - instead of this class duplicating them.
     * An environment file's body is replaced before it is kept: spidEy proves the file is
     * readable, and has no business holding the secrets in it.
     */
    public static List<HttpExchange> evidence(List<ProbeObservation> observations) {
        List<HttpExchange> out = new ArrayList<>();
        for (ProbeObservation o : observations) {
            if (!EVIDENCE_PROBES.contains(o.request().probeId()) || !isPositive(o)) {
                continue;
            }
            String body = o.request().probeId().equals("dotenv")
                    ? "[" + envKeys(o.bodyHead()).size() + " KEY=value lines withheld by spidEy]"
                    : o.bodyHead();
            out.add(toExchange(o, body));
        }
        return out;
    }

    /** The id an observation's evidence exchange carries; stable across runs. */
    public static String evidenceId(ProbeObservation o) {
        return "probe-" + Ids.of(o.request().method(), o.request().url());
    }

    private static HttpExchange toExchange(ProbeObservation o, String body) {
        URI uri = URI.create(o.request().url());
        boolean tls = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() > 0 ? uri.getPort() : (tls ? 443 : 80);
        List<Header> responseHeaders = new ArrayList<>();
        if (!o.contentType().isEmpty()) {
            responseHeaders.add(new Header("Content-Type", o.contentType()));
        }
        o.headers().forEach((k, v) -> {
            if (!k.equalsIgnoreCase("Content-Type")) {
                responseHeaders.add(new Header(k, v));
            }
        });
        return new HttpExchange(evidenceId(o), Source.SPIDEY_PROBE, Instant.now(), true,
                o.request().method(), uri.getHost(), port, tls,
                uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath(),
                uri.getRawQuery() == null ? "" : uri.getRawQuery(),
                List.of(), "", "", o.status(), responseHeaders, body, o.contentType(),
                0L, o.length(), null);
    }

    // ------------------------------------------------------------------ step 2: verdicts

    /**
     * Interprets observations against an analysis that already includes their evidence.
     */
    public static Interpretation interpret(List<ProbeObservation> observations, AnalysisResult result) {
        List<Verdict> verdicts = new ArrayList<>();
        List<ChecklistItem> leads = new ArrayList<>();
        List<String> log = new ArrayList<>();
        Map<String, EndpointTemplate> byKey = result.templatesByKey();
        Set<String> itemIds = new LinkedHashSet<>();
        result.checklist().forEach(i -> itemIds.add(i.id()));

        for (ProbeObservation o : observations) {
            String probe = o.request().probeId();
            String path = o.request().path();
            switch (probe) {
                case "git-head" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        String head = o.bodyHead().strip().lines().findFirst().orElse("");
                        confirm(verdicts, key, "exposed-files", "vcs-directory",
                                "Probe read " + path + ": \"" + abbreviate(head, 80) + "\"");
                        confirm(verdicts, key, "exposed-files", "confirm-served",
                                "Served as a real git file, not an application page.");
                        log.add("confirmed: readable " + path);
                    }
                }
                case "dotenv" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        List<String> keys = envKeys(o.bodyHead());
                        confirm(verdicts, key, "exposed-files", "env-and-config",
                                "Probe read " + path + ": " + keys.size() + " variables ("
                                        + abbreviate(String.join(", ", keys), 120)
                                        + "). Values were not stored.");
                        confirm(verdicts, key, "exposed-files", "confirm-served",
                                "Served as a real environment file, not an application page.");
                        log.add("confirmed: readable " + path + " (" + keys.size() + " variables)");
                    }
                }
                case "openapi-json", "swagger-json", "springdoc" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        List<String> documented = documentedOperations(o.bodyHead());
                        confirm(verdicts, key, "exposed-files", "api-documentation",
                                "Probe read " + path + ": " + documented.size() + " operations documented.");
                        confirm(verdicts, key, "exposed-files", "confirm-served",
                                "Served as an API description document.");
                        List<String> unseen = unseen(documented, result, o.request().origin());
                        if (key != null && !unseen.isEmpty()) {
                            leads.add(unseenLead(key, path, documented.size(), unseen));
                        }
                        log.add("confirmed: API documentation at " + path + ", "
                                + unseen.size() + " operation(s) never seen in traffic");
                    }
                }
                case "actuator" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        confirm(verdicts, key, "exposed-files", "actuator-endpoints",
                                "Probe read " + path + ", which links: "
                                        + abbreviate(String.join(", ", actuatorLinks(o.bodyHead())), 160));
                        confirm(verdicts, key, "exposed-files", "confirm-served",
                                "Served as a real actuator index.");
                        log.add("confirmed: management endpoints at " + path);
                    }
                }
                case "sourcemap" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        if (key != null) {
                            ChecklistItem lead = lead(key, "exposed-files", "sourcemap-published",
                                    "Source map is published",
                                    "The probe fetched " + path + " and it is a real source map listing "
                                            + sourceCount(o.bodyHead()) + " original file(s). It "
                                            + "reconstructs the unminified client source.",
                                    3, 1, List.of(Payload.of("source map", path)));
                            leads.add(lead);
                            verdicts.add(new Verdict(key, "exposed-files", "sourcemap-published",
                                    ItemStatus.CONFIRMED, "Probe fetched " + path + "."));
                        }
                        log.add("confirmed: source map at " + path);
                    }
                }
                case "robots" -> {
                    if (isPositive(o)) {
                        String key = evidenceKey(o, result);
                        List<String> disallowed = disallowed(o.bodyHead());
                        if (key != null && !disallowed.isEmpty()) {
                            leads.add(lead(key, "exposed-files", "robots-disallowed",
                                    "robots.txt names " + disallowed.size() + " path(s) to look at",
                                    "Paths a site asks crawlers to avoid are often the ones worth "
                                            + "testing. These are leads, not findings.",
                                    2, 1, disallowed.stream().limit(MAX_LISTED)
                                            .map(p -> Payload.of("disallowed", p)).toList()));
                        }
                    }
                }
                case "cors-reflection" -> {
                    String acao = o.header("Access-Control-Allow-Origin");
                    boolean credentials = "true".equalsIgnoreCase(o.header("Access-Control-Allow-Credentials").strip());
                    String key = o.request().endpointKey();
                    boolean reflected = acao.strip().equals(SafeProbeCatalog.PROBE_ORIGIN);
                    if (reflected) {
                        String note = "Probe sent Origin: " + SafeProbeCatalog.PROBE_ORIGIN
                                + " and it was reflected" + (credentials
                                ? ", with Access-Control-Allow-Credentials: true - authenticated responses are readable cross-site."
                                : ", without credentials.");
                        String id = ChecklistItem.idFor(key, "cors", "origin-reflection");
                        if (!itemIds.contains(id)) {
                            leads.add(lead(key, "cors", "origin-reflection", "The Origin header is reflected back",
                                    "Confirmed by spidEy's CORS probe.", credentials ? 5 : 3, 1, List.of(
                                            Payload.of("probe origin", "Origin: " + SafeProbeCatalog.PROBE_ORIGIN))));
                        }
                        verdicts.add(new Verdict(key, "cors", "origin-reflection", ItemStatus.CONFIRMED, note));
                        log.add("confirmed: arbitrary Origin reflected on " + path
                                + (credentials ? " (with credentials)" : ""));
                    } else if (o.ok() && itemIds.contains(ChecklistItem.idFor(key, "cors", "origin-reflection"))) {
                        // Only refutes the arbitrary-origin claim. Null origin and prefix
                        // tricks are different tests and stay open.
                        verdicts.add(new Verdict(key, "cors", "origin-reflection", ItemStatus.NOT_APPLICABLE,
                                "Probe sent Origin: " + SafeProbeCatalog.PROBE_ORIGIN + "; not reflected (ACAO: "
                                        + (acao.isEmpty() ? "absent" : acao) + ")."));
                    }
                }
                case "options" -> {
                    String allow = o.header("Allow");
                    if (!allow.isEmpty()) {
                        verdicts.add(new Verdict(o.request().endpointKey(), "rest-api", "method-tampering",
                                null, "OPTIONS advertises: " + allow));
                    }
                }
                case "graphql-schema" -> {
                    String key = o.request().endpointKey();
                    if (o.ok() && o.bodyHead().contains("\"__schema\"")) {
                        int types = countOccurrences(o.bodyHead(), "\"name\"");
                        verdicts.add(new Verdict(key, "graphql", "introspection", ItemStatus.CONFIRMED,
                                "Probe ran {__schema{types{name}}}: introspection is enabled, "
                                        + types + " type name(s) returned."));
                        log.add("confirmed: GraphQL introspection enabled at " + path);
                    } else if (o.bodyHead().toLowerCase(Locale.ROOT).contains("introspection")) {
                        // Refutes the plain introspection item only; the bypass variants stay open.
                        verdicts.add(new Verdict(key, "graphql", "introspection", ItemStatus.NOT_APPLICABLE,
                                "Probe ran {__schema{types{name}}} and it was refused: \""
                                        + abbreviate(o.bodyHead().strip(), 120) + "\""));
                    }
                }
                case "graphql-introspection" -> {
                    if (o.ok() && o.bodyHead().contains("__typename")) {
                        verdicts.add(new Verdict(o.request().endpointKey(), "graphql", "introspection",
                                null, "Endpoint answers GraphQL ({__typename} resolved)."));
                    }
                }
                default -> {
                    // robots/sitemap/security.txt and others carry nothing to conclude.
                }
            }
        }
        // A verdict about an item that does not exist is dropped here rather than applied blind.
        Set<String> leadIds = new LinkedHashSet<>();
        leads.forEach(l -> leadIds.add(l.id()));
        List<Verdict> applicable = verdicts.stream()
                .filter(v -> v.endpointKey() != null)
                .filter(v -> itemIds.contains(v.itemId()) || leadIds.contains(v.itemId()))
                .toList();
        return new Interpretation(applicable, leads, log);
    }

    // ------------------------------------------------------------------ positivity

    /**
     * Whether a path probe's answer is the real thing.
     *
     * <p>Judged on the body's shape, never on status alone, because a single-page app answers
     * every path with a 200 and its HTML shell.
     */
    public static boolean isPositive(ProbeObservation o) {
        if (!o.ok()) {
            return false;
        }
        String body = o.bodyHead();
        String trimmed = body.strip();
        return switch (o.request().probeId()) {
            case "git-head" -> !o.isHtml() && (trimmed.startsWith("ref: refs/") || isHex40(trimmed));
            case "dotenv" -> !o.isHtml() && !envKeys(body).isEmpty();
            case "openapi-json", "swagger-json", "springdoc" ->
                    !o.isHtml() && jsonObject(body) instanceof Map<?, ?> m
                            && (m.containsKey("openapi") || m.containsKey("swagger")) && m.get("paths") instanceof Map;
            case "actuator" -> !o.isHtml() && jsonObject(body) instanceof Map<?, ?> m && m.get("_links") instanceof Map;
            case "sourcemap" -> !o.isHtml() && jsonObject(body) instanceof Map<?, ?> m
                    && m.containsKey("mappings") && (m.containsKey("sources") || m.containsKey("sourcesContent"));
            case "robots" -> !o.isHtml() && trimmed.toLowerCase(Locale.ROOT).contains("user-agent");
            default -> false;
        };
    }

    // ------------------------------------------------------------------ parsing helpers

    /** Variable names from an env file. Values are deliberately never returned. */
    static List<String> envKeys(String body) {
        List<String> keys = new ArrayList<>();
        for (String line : body.split("\n")) {
            String l = line.strip();
            if (l.isEmpty() || l.startsWith("#")) {
                continue;
            }
            if (l.startsWith("export ")) {
                l = l.substring(7).strip();
            }
            int eq = l.indexOf('=');
            if (eq <= 0) {
                continue;
            }
            String name = l.substring(0, eq);
            if (isEnvName(name)) {
                keys.add(name);
            }
        }
        return keys;
    }

    private static boolean isEnvName(String name) {
        if (name.isEmpty() || name.length() > 64 || Character.isDigit(name.charAt(0))) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (!((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_')) {
                return false;
            }
        }
        return true;
    }

    /** {@code "GET /users/{id}"} for each documented operation. */
    static List<String> documentedOperations(String body) {
        List<String> out = new ArrayList<>();
        if (!(jsonObject(body) instanceof Map<?, ?> root) || !(root.get("paths") instanceof Map<?, ?> paths)) {
            return out;
        }
        String base = "";
        if (root.get("basePath") instanceof String b && !b.equals("/")) {
            base = b.endsWith("/") ? b.substring(0, b.length() - 1) : b;
        }
        for (Map.Entry<?, ?> entry : paths.entrySet()) {
            if (!(entry.getValue() instanceof Map<?, ?> methods)) {
                continue;
            }
            for (Object method : methods.keySet()) {
                String m = String.valueOf(method).toUpperCase(Locale.ROOT);
                if (Set.of("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS").contains(m)) {
                    out.add(m + " " + base + entry.getKey());
                }
            }
        }
        return out;
    }

    /**
     * Documented operations that never appeared in traffic.
     *
     * <p>Compared by shape: {@code /users/{userId}} in the document and {@code /users/{id}} in
     * the templates are the same route, so every placeholder is reduced to {@code {}} first.
     */
    static List<String> unseen(List<String> documented, AnalysisResult result, String origin) {
        Set<String> observed = new LinkedHashSet<>();
        for (EndpointTemplate t : result.templates()) {
            if (t.origin().equalsIgnoreCase(origin)) {
                observed.add(t.method() + " " + shape(t.templatePath()));
            }
        }
        List<String> out = new ArrayList<>();
        for (String operation : documented) {
            int space = operation.indexOf(' ');
            String key = operation.substring(0, space) + " " + shape(operation.substring(space + 1));
            if (!observed.contains(key)) {
                out.add(operation);
            }
        }
        return out;
    }

    private static String shape(String path) {
        StringBuilder out = new StringBuilder();
        for (String segment : path.split("/")) {
            if (segment.isEmpty()) {
                continue;
            }
            out.append('/').append(segment.startsWith("{") && segment.endsWith("}") ? "{}" : segment);
        }
        return out.length() == 0 ? "/" : out.toString();
    }

    private static List<String> actuatorLinks(String body) {
        List<String> out = new ArrayList<>();
        if (jsonObject(body) instanceof Map<?, ?> root && root.get("_links") instanceof Map<?, ?> links) {
            links.keySet().forEach(k -> {
                if (!"self".equals(k)) {
                    out.add(String.valueOf(k));
                }
            });
        }
        return out;
    }

    private static List<String> disallowed(String body) {
        List<String> out = new ArrayList<>();
        for (String line : body.split("\n")) {
            String l = line.strip();
            if (l.toLowerCase(Locale.ROOT).startsWith("disallow:")) {
                String value = l.substring("disallow:".length()).strip();
                if (!value.isEmpty() && !value.equals("/") && !out.contains(value)) {
                    out.add(value);
                }
            }
        }
        return out;
    }

    private static int sourceCount(String body) {
        if (jsonObject(body) instanceof Map<?, ?> m && m.get("sources") instanceof List<?> l) {
            return l.size();
        }
        return 0;
    }

    private static Object jsonObject(String body) {
        String trimmed = body.strip();
        if (!trimmed.startsWith("{")) {
            return null;
        }
        try {
            return Json.read(trimmed);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static boolean isHex40(String text) {
        if (text.length() != 40) {
            return false;
        }
        for (int i = 0; i < 40; i++) {
            char c = text.charAt(i);
            if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
                return false;
            }
        }
        return true;
    }

    private static int countOccurrences(String text, String needle) {
        int count = 0;
        for (int at = text.indexOf(needle); at >= 0; at = text.indexOf(needle, at + 1)) {
            count++;
        }
        return count;
    }

    /** The endpoint the evidence exchange was templated into, or null if it is not there. */
    private static String evidenceKey(ProbeObservation o, AnalysisResult result) {
        String id = evidenceId(o);
        for (EndpointTemplate t : result.templates()) {
            if (t.exampleExchangeIds().contains(id)) {
                return t.key();
            }
        }
        return null;
    }

    private static void confirm(List<Verdict> verdicts, String key, String skill, String test, String note) {
        if (key != null) {
            verdicts.add(new Verdict(key, skill, test, ItemStatus.CONFIRMED, note));
        }
    }

    private static ChecklistItem unseenLead(String key, String docPath, int total, List<String> unseen) {
        List<Payload> payloads = unseen.stream().limit(MAX_LISTED).map(op -> Payload.of("undocumented in traffic", op)).toList();
        String more = unseen.size() > MAX_LISTED ? " (first " + MAX_LISTED + " listed)" : "";
        return lead(key, "rest-api", "documented-but-unseen",
                unseen.size() + " documented API operation(s) never seen in traffic",
                docPath + " documents " + total + " operations; " + unseen.size()
                        + " of them never appeared in the proxy history" + more + ". Endpoints the "
                        + "client never calls are the ones least likely to have been tested.",
                4, 1, payloads);
    }

    private static ChecklistItem lead(String endpointKey, String skill, String test, String title,
                                      String rationale, int impact, int effort, List<Payload> payloads) {
        return new ChecklistItem(ChecklistItem.idFor(endpointKey, skill, test), "", endpointKey, skill, test,
                title, rationale, impact, 0.9, effort, 0.0, ItemStatus.TODO, Origin.SAFE_PROBE,
                payloads, List.of(), List.of(), "", Instant.now());
    }

    private static String abbreviate(String text, int max) {
        String one = text.replace('\n', ' ').replace('\r', ' ');
        return one.length() <= max ? one : one.substring(0, max - 1) + "…";
    }
}
