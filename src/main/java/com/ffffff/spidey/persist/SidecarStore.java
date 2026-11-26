package com.ffffff.spidey.persist;

import com.ffffff.miner.core.AtomicFiles;
import com.ffffff.miner.core.Json;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Source;
import com.ffffff.spidey.probe.ProbeInterpreter;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.score.Ranker;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reads and writes the sidecar file that carries an engagement's checklist between sessions.
 *
 * <p>A plain JSON file next to the Burp project rather than the project's own extension
 * store, for three reasons that all point the same way: it survives being opened in an
 * editor, it diffs in git, and it can be handed to somebody else without shipping them the
 * whole project. It also works identically on Community, where project-scoped extension data
 * is memory-only and would quietly evaporate on restart.
 *
 * <p>What is saved is deliberately split. Detection output - endpoints, surfaces, scores - is
 * derived data and is rewritten from scratch on every analysis; only the tester's own state
 * is authoritative. On load, therefore, the file contributes {@code status} and {@code notes}
 * and nothing else, which is what makes editing a skill and re-running safe. The derived
 * fields are still written out, because a sidecar you cannot read is not much of a
 * deliverable.
 */
public final class SidecarStore {

    /** Bumped only for a change that older readers could not make sense of. */
    public static final int FORMAT_VERSION = 1;

    /** The tester's own state, the half of the file that survives a re-analysis. */
    public record UserState(ItemStatus status, String notes, Instant updated, List<Payload> extraPayloads) {

        public UserState {
            status = status == null ? ItemStatus.TODO : status;
            notes = notes == null ? "" : notes;
            updated = updated == null ? Instant.EPOCH : updated;
            extraPayloads = extraPayloads == null ? List.of() : List.copyOf(extraPayloads);
        }

        public UserState(ItemStatus status, String notes, Instant updated) {
            this(status, notes, updated, List.of());
        }

        /**
         * The tester-owned part of an item. Model-generated payloads count: the tester asked
         * for them on this item, and a re-analysis regenerating the item from its skill must
         * not throw them away.
         */
        public static UserState of(ChecklistItem item) {
            List<Payload> extra = item.payloads().stream()
                    .filter(p -> p.name().startsWith(Payload.MODEL_PREFIX))
                    .toList();
            return new UserState(item.status(), item.notes(), item.updated(), extra);
        }

        boolean isEmpty() {
            return status == ItemStatus.TODO && notes.isEmpty() && extraPayloads.isEmpty();
        }
    }

    private SidecarStore() {
    }

    /**
     * Writes the checklist.
     *
     * <p>Atomic, via the project's existing temp-and-rename helper: a crash partway through
     * writing must not leave a tester with a truncated engagement.
     */
    public static void save(Path file, List<EndpointTemplate> endpoints,
                            List<ChecklistItem> checklist, Instant savedAt) throws IOException {
        save(file, endpoints, checklist, List.of(), savedAt);
    }

    /**
     * Writes the checklist, plus the probe responses that back its probe findings.
     *
     * <p>Probe responses have to be kept here because they exist nowhere else: spidEy sends
     * probes through Burp's HTTP client, so they never appear in proxy history, and a fresh
     * "Analyze history" would otherwise rebuild the corpus without them - taking the confirmed
     * {@code /.git/HEAD} finding with it.
     */
    public static void save(Path file, List<EndpointTemplate> endpoints, List<ChecklistItem> checklist,
                            List<HttpExchange> probeEvidence, Instant savedAt) throws IOException {
        save(file, endpoints, checklist, probeEvidence, Map.of(), savedAt);
    }

    /**
     * Writes everything, including what each payload's last run saw and the tester's verdict
     * on it - the record of which payloads worked, which did not, and which only looked like
     * they did.
     */
    public static void save(Path file, List<EndpointTemplate> endpoints, List<ChecklistItem> checklist,
                            List<HttpExchange> probeEvidence,
                            Map<String, Map<String, com.ffffff.spidey.model.PayloadResult>> payloadResults,
                            Instant savedAt) throws IOException {
        Map<String, Object> root = new LinkedHashMap<>();
        root.put("format", (long) FORMAT_VERSION);
        root.put("tool", "spidEy");
        root.put("savedAt", savedAt.toString());

        List<Object> endpointRows = new ArrayList<>(endpoints.size());
        for (EndpointTemplate t : endpoints) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("key", t.key());
            row.put("method", t.method());
            row.put("host", t.host());
            row.put("path", t.templatePath());
            row.put("hits", (long) t.hitCount());
            row.put("authenticated", t.authenticated());
            row.put("params", new ArrayList<Object>(t.allParams()));
            endpointRows.add(row);
        }
        root.put("endpoints", endpointRows);

        List<Object> itemRows = new ArrayList<>(checklist.size());
        for (ChecklistItem item : checklist) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", item.id());
            row.put("endpoint", item.endpointKey());
            row.put("skill", item.skillId());
            row.put("test", item.testId());
            row.put("title", item.title());
            row.put("score", item.score());
            row.put("status", item.status().name());
            row.put("notes", item.notes());
            row.put("updated", item.updated().toString());
            row.put("origin", item.origin().name());
            List<Object> extra = new ArrayList<>();
            for (Payload payload : UserState.of(item).extraPayloads()) {
                extra.add(payloadRow(payload));
            }
            if (!extra.isEmpty()) {
                row.put("extraPayloads", extra);
            }
            // Rule items are regenerated from the skills on every analysis, so only their
            // identity and the tester's state are worth keeping. Anything else - a model's
            // finding, a manual entry - exists nowhere but here, so it is written out whole.
            if (item.origin() != Origin.SKILL_RULE) {
                row.put("rationale", item.rationale());
                row.put("impact", (long) item.impact());
                row.put("likelihood", item.likelihood());
                row.put("effort", (long) item.effort());
                row.put("owasp", new ArrayList<Object>(item.owaspTags()));
                List<Object> payloads = new ArrayList<>();
                for (Payload payload : item.payloads()) {
                    payloads.add(payloadRow(payload));
                }
                row.put("payloads", payloads);
            }
            itemRows.add(row);
        }
        root.put("checklist", itemRows);

        List<Object> evidenceRows = new ArrayList<>();
        for (HttpExchange e : probeEvidence) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", e.id());
            row.put("method", e.method());
            row.put("host", e.host());
            row.put("port", (long) e.port());
            row.put("tls", e.tls());
            row.put("path", e.path());
            row.put("query", e.query());
            row.put("status", (long) e.status());
            row.put("contentType", e.responseContentType());
            Map<String, Object> headers = new LinkedHashMap<>();
            e.responseHeaders().forEach(h -> headers.putIfAbsent(h.name(), h.value()));
            row.put("headers", headers);
            String body = e.responseBody();
            row.put("body", body.length() > EVIDENCE_BODY_LIMIT ? body.substring(0, EVIDENCE_BODY_LIMIT) : body);
            row.put("length", (long) e.responseLength());
            evidenceRows.add(row);
        }
        root.put("probeEvidence", evidenceRows);

        List<Object> resultRows = new ArrayList<>();
        payloadResults.forEach((itemId, byValue) -> byValue.values().forEach(r -> {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("item", itemId);
            row.put("name", r.name());
            row.put("value", r.value());
            if (r.run() != null) {
                row.put("run", r.run().name());
                row.put("runAt", String.valueOf(r.runAt()));
                row.put("positions", new ArrayList<Object>(r.positions()));
            }
            if (r.verdict() != null) {
                row.put("verdict", r.verdict().name());
                row.put("verdictAt", String.valueOf(r.verdictAt()));
            }
            resultRows.add(row);
        }));
        root.put("payloadResults", resultRows);

        AtomicFiles.writeString(file, Json.write(root));
    }

    /** Per-payload results by item id, then by payload value. Empty for an older or missing file. */
    public static Map<String, Map<String, com.ffffff.spidey.model.PayloadResult>> loadPayloadResults(Path file) {
        Map<String, Map<String, com.ffffff.spidey.model.PayloadResult>> out = new LinkedHashMap<>();
        if (file == null || !Files.isReadable(file)) {
            return out;
        }
        try {
            Map<String, Object> root = Json.readObject(Files.readString(file));
            if (!(root.get("payloadResults") instanceof List<?> rows)) {
                return out;
            }
            for (Object row : rows) {
                if (!(row instanceof Map<?, ?> m) || m.get("item") == null || m.get("value") == null) {
                    continue;
                }
                List<String> positions = new ArrayList<>();
                if (m.get("positions") instanceof List<?> ps) {
                    ps.forEach(x -> positions.add(String.valueOf(x)));
                }
                var result = new com.ffffff.spidey.model.PayloadResult(text(m.get("name")), text(m.get("value")),
                        com.ffffff.spidey.model.PayloadResult.parseRun(text(m.get("run"))), positions,
                        instant(m.get("runAt")),
                        com.ffffff.spidey.model.PayloadResult.Verdict.parse(text(m.get("verdict"))),
                        instant(m.get("verdictAt")));
                out.computeIfAbsent(text(m.get("item")), k -> new LinkedHashMap<>()).put(result.key(), result);
            }
        } catch (IOException | RuntimeException e) {
            return new LinkedHashMap<>();
        }
        return out;
    }

    private static Instant instant(Object value) {
        try {
            return value == null ? null : Instant.parse(String.valueOf(value));
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Reads the tester's state back, keyed by checklist item id.
     *
     * <p>A missing, unreadable or corrupt file yields an empty map rather than an exception.
     * Losing saved status is bad; refusing to start because a file was hand-edited into
     * invalidity is worse, and the tester can see the checklist is blank.
     */
    public static Map<String, UserState> loadUserState(Path file) {
        Map<String, UserState> out = new LinkedHashMap<>();
        if (file == null || !Files.isReadable(file)) {
            return out;
        }
        try {
            Map<String, Object> root = Json.readObject(Files.readString(file));
            if (!(root.get("checklist") instanceof List<?> rows)) {
                return out;
            }
            for (Object row : rows) {
                if (!(row instanceof Map<?, ?> map)) {
                    continue;
                }
                Object id = map.get("id");
                if (id == null) {
                    continue;
                }
                out.put(String.valueOf(id), new UserState(
                        ItemStatus.parse(String.valueOf(map.get("status")), ItemStatus.TODO),
                        map.get("notes") == null ? "" : String.valueOf(map.get("notes")),
                        parseInstant(map.get("updated")),
                        payloads(map.get("extraPayloads"))));
            }
        } catch (IOException | RuntimeException e) {
            return new LinkedHashMap<>();
        }
        return out;
    }

    /**
     * Folds saved state onto a freshly analysed checklist.
     *
     * <p>The merge that makes a retest work. Item ids are a pure function of endpoint, skill
     * and test, so an endpoint that is still present gets its old status and notes back,
     * newly discovered surfaces arrive as TODO, and items whose endpoint has vanished simply
     * do not reappear.
     */
    public static List<ChecklistItem> merge(List<ChecklistItem> fresh, Map<String, UserState> saved) {
        if (saved.isEmpty()) {
            return fresh;
        }
        List<ChecklistItem> out = new ArrayList<>(fresh.size());
        for (ChecklistItem item : fresh) {
            UserState state = saved.get(item.id());
            if (state == null || state.isEmpty()) {
                out.add(item);
                continue;
            }
            List<Payload> payloads = new ArrayList<>(item.payloads());
            for (Payload extra : state.extraPayloads()) {
                if (payloads.stream().noneMatch(p -> p.value().equals(extra.value()))) {
                    payloads.add(extra);
                }
            }
            out.add(new ChecklistItem(
                    item.id(), item.surfaceId(), item.endpointKey(), item.skillId(), item.testId(),
                    item.title(), item.rationale(), item.impact(), item.likelihood(), item.effort(),
                    item.score(), state.status(), item.origin(),
                    payloads, item.references(), item.owaspTags(),
                    state.notes(), state.updated()));
        }
        return out;
    }

    /**
     * Items that cannot be regenerated by re-running the skills: model findings and manual
     * entries. Read back whole, so they survive a restart.
     */
    public static List<ChecklistItem> loadCarried(Path file) {
        List<ChecklistItem> out = new ArrayList<>();
        if (file == null || !Files.isReadable(file)) {
            return out;
        }
        try {
            Map<String, Object> root = Json.readObject(Files.readString(file));
            if (!(root.get("checklist") instanceof List<?> rows)) {
                return out;
            }
            for (Object row : rows) {
                if (!(row instanceof Map<?, ?> map)) {
                    continue;
                }
                Origin origin = parseOrigin(map.get("origin"));
                if (origin == Origin.SKILL_RULE || map.get("id") == null) {
                    continue;
                }
                List<Payload> payloads = payloads(map.get("payloads"));
                List<String> owasp = new ArrayList<>();
                if (map.get("owasp") instanceof List<?> tags) {
                    tags.forEach(t -> owasp.add(String.valueOf(t)));
                }
                out.add(new ChecklistItem(
                        text(map.get("id")), "", text(map.get("endpoint")), text(map.get("skill")),
                        text(map.get("test")), text(map.get("title")), text(map.get("rationale")),
                        (int) number(map.get("impact"), 3), number(map.get("likelihood"), 0.3),
                        (int) number(map.get("effort"), 2), 0.0,
                        ItemStatus.parse(text(map.get("status")), ItemStatus.TODO), origin,
                        payloads, List.of(), owasp, text(map.get("notes")),
                        parseInstant(map.get("updated"))));
            }
        } catch (IOException | RuntimeException e) {
            return new ArrayList<>();
        }
        return out;
    }

    /**
     * Combines a fresh analysis with carried items and the tester's state, then ranks the lot.
     *
     * <p>Fixes two things a re-analysis used to get wrong. Carried items - a model's findings,
     * manual entries - were dropped, because a fresh run only regenerates what the skills
     * produce. And model findings were never ranked at all: they arrived with a score of zero
     * and sank below everything regardless of merit.
     *
     * <p>A carried item is kept only while its endpoint still exists; if the endpoint has gone
     * from the traffic, so has the thing the finding was about.
     */
    public static List<ChecklistItem> fold(List<ChecklistItem> fresh, Iterable<ChecklistItem> carried,
                                           Map<String, UserState> saved,
                                           Map<String, EndpointTemplate> endpoints, int hitThreshold) {
        Map<String, ChecklistItem> byId = new LinkedHashMap<>();
        for (ChecklistItem item : fresh) {
            byId.put(item.id(), item);
        }
        for (ChecklistItem item : carried) {
            if (endpoints.containsKey(item.endpointKey())) {
                byId.putIfAbsent(item.id(), item);
            }
        }
        return Ranker.rank(merge(new ArrayList<>(byId.values()), saved), endpoints, hitThreshold);
    }

    private static Map<String, Object> payloadRow(Payload payload) {
        Map<String, Object> row = new LinkedHashMap<>();
        row.put("name", payload.name());
        row.put("value", payload.value());
        row.put("note", payload.note());
        row.put("destructive", payload.destructive());
        if (!payload.where().isEmpty()) {
            row.put("where", payload.where());
        }
        if (!payload.expect().isEmpty()) {
            row.put("expect", payload.expect());
        }
        return row;
    }

    private static List<Payload> payloads(Object node) {
        List<Payload> out = new ArrayList<>();
        if (node instanceof List<?> list) {
            for (Object entry : list) {
                if (entry instanceof Map<?, ?> p) {
                    out.add(new Payload(text(p.get("name")), text(p.get("value")),
                            text(p.get("note")), Boolean.TRUE.equals(p.get("destructive")),
                            text(p.get("where")), text(p.get("expect"))));
                }
            }
        }
        return out;
    }

    /** Probe response bodies are kept short: enough to show the shape that proved the finding. */
    static final int EVIDENCE_BODY_LIMIT = 8 * 1024;

    /** Probe responses saved with the checklist, ready to rejoin the corpus. */
    public static List<HttpExchange> loadProbeEvidence(Path file) {
        List<HttpExchange> out = new ArrayList<>();
        if (file == null || !Files.isReadable(file)) {
            return out;
        }
        try {
            Map<String, Object> root = Json.readObject(Files.readString(file));
            if (!(root.get("probeEvidence") instanceof List<?> rows)) {
                return out;
            }
            for (Object row : rows) {
                if (!(row instanceof Map<?, ?> m) || m.get("id") == null) {
                    continue;
                }
                List<Header> headers = new ArrayList<>();
                if (m.get("headers") instanceof Map<?, ?> hs) {
                    hs.forEach((k, v) -> headers.add(new Header(String.valueOf(k), String.valueOf(v))));
                }
                out.add(new HttpExchange(text(m.get("id")), Source.SPIDEY_PROBE, Instant.EPOCH, true,
                        text(m.get("method")), text(m.get("host")), (int) number(m.get("port"), 443),
                        Boolean.TRUE.equals(m.get("tls")), text(m.get("path")), text(m.get("query")),
                        List.of(), "", "", (int) number(m.get("status"), 0), headers, text(m.get("body")),
                        text(m.get("contentType")), 0L, (int) number(m.get("length"), 0), null));
            }
        } catch (IOException | RuntimeException e) {
            return new ArrayList<>();
        }
        return out;
    }

    /**
     * Applies probe verdicts to the tester's state.
     *
     * <p>Touches only items still at TODO. A verdict is a machine's reading of one response; once
     * the tester has made a call on an item, theirs stands. Notes are appended, marked as
     * spidEy's, and never duplicated, so re-running probes is idempotent.
     *
     * @return the state entries that changed, keyed by item id
     */
    public static Map<String, UserState> applyVerdicts(List<ChecklistItem> checklist,
                                                       List<ProbeInterpreter.Verdict> verdicts,
                                                       Map<String, UserState> saved, Instant now) {
        Map<String, ChecklistItem> byId = new LinkedHashMap<>();
        for (ChecklistItem item : checklist) {
            byId.put(item.id(), item);
        }
        Map<String, UserState> changed = new LinkedHashMap<>();
        for (ProbeInterpreter.Verdict verdict : verdicts) {
            String id = verdict.itemId();
            ChecklistItem item = byId.get(id);
            if (item == null) {
                continue;
            }
            UserState current = changed.containsKey(id) ? changed.get(id)
                    : saved.getOrDefault(id, UserState.of(item));
            if (current.status() != ItemStatus.TODO) {
                continue;
            }
            String line = "[spidEy probe] " + verdict.note();
            String notes = current.notes().contains(line) ? current.notes()
                    : (current.notes().isBlank() ? line : current.notes() + "\n" + line);
            ItemStatus status = verdict.status() == null ? current.status() : verdict.status();
            changed.put(id, new UserState(status, notes, now, current.extraPayloads()));
        }
        return changed;
    }

    private static Origin parseOrigin(Object value) {
        if (value == null) {
            return Origin.SKILL_RULE;
        }
        try {
            return Origin.valueOf(String.valueOf(value));
        } catch (IllegalArgumentException e) {
            return Origin.SKILL_RULE;
        }
    }

    private static String text(Object value) {
        return value == null ? "" : String.valueOf(value);
    }

    private static double number(Object value, double fallback) {
        return value instanceof Number n ? n.doubleValue() : fallback;
    }

    private static Instant parseInstant(Object value) {
        if (value == null) {
            return Instant.EPOCH;
        }
        try {
            return Instant.parse(String.valueOf(value));
        } catch (RuntimeException e) {
            return Instant.EPOCH;
        }
    }
}
