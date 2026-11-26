package com.ffffff.miner.store;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MarkerRange;
import com.ffffff.miner.core.Severity;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Conversion between a {@link Finding} and the plain map form written to disk.
 *
 * <p>A deliberate separation: no Montoya type ever reaches the serialiser, and the
 * on-disk shape can evolve independently of the runtime object.
 */
final class FindingRecord {

    private FindingRecord() {
    }

    static Map<String, Object> toMap(Finding f) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("id", f.id());
        m.put("key", f.dedupKey());
        m.put("type", f.type().id());
        m.put("title", f.title());
        m.put("severity", f.severity().name());
        m.put("confidence", f.confidence().name());
        m.put("host", f.host());
        m.put("port", (long) f.port());
        m.put("secure", f.secure());
        m.put("url", f.url());
        m.put("discriminator", f.discriminator());
        m.put("detail", f.detail());
        m.put("firstSeen", f.firstSeen().toString());
        m.put("lastSeen", f.lastSeen().toString());
        m.put("occurrences", (long) f.occurrences());
        m.put("falsePositive", f.isFalsePositive());
        m.put("note", f.note());
        m.put("tags", new ArrayList<String>(f.tags()));

        List<Object> evidence = new ArrayList<>();
        for (Evidence e : f.evidence()) {
            Map<String, Object> em = new LinkedHashMap<>();
            em.put("value", e.value());
            em.put("detail", e.detail());
            em.put("responseMarkers", markersToList(e.responseMarkers()));
            em.put("requestMarkers", markersToList(e.requestMarkers()));
            evidence.add(em);
        }
        m.put("evidence", evidence);
        m.put("attributes", new LinkedHashMap<>(f.attributes()));
        return m;
    }

    /**
     * Rebuilds a finding from its stored map.
     *
     * @param ref the evidence reference to attach; the caller supplies a persisted one
     *            backed by {@link MessageStore}
     */
    @SuppressWarnings("unchecked")
    static Finding fromMap(Map<String, Object> m, EvidenceRef ref) {
        FindingType type = FindingType.byId(str(m, "type"), FindingType.SCAN_ERROR);

        FindingDraft.Builder builder = FindingDraft.of(type, ref)
                .title(str(m, "title"))
                .severity(Severity.parse(str(m, "severity"), type.defaultSeverity()))
                .confidence(Confidence.parse(str(m, "confidence"), type.defaultConfidence()))
                .detail(str(m, "detail"));

        Object evidenceRaw = m.get("evidence");
        if (evidenceRaw instanceof List<?> list) {
            for (Object item : list) {
                if (item instanceof Map<?, ?> em) {
                    Map<String, Object> e = (Map<String, Object>) em;
                    builder.evidence(new Evidence(
                            str(e, "value"),
                            str(e, "detail"),
                            markersFromList(e.get("responseMarkers")),
                            markersFromList(e.get("requestMarkers"))));
                }
            }
        }

        Object attrsRaw = m.get("attributes");
        if (attrsRaw instanceof Map<?, ?> attrs) {
            attrs.forEach((k, v) -> builder.attribute(String.valueOf(k), String.valueOf(v)));
        }

        // Carry the discriminator across verbatim. It used to be recovered by stripping
        // a reconstructed prefix off the stored key, which silently produced the wrong
        // identity whenever the two key builders disagreed by so much as a separator -
        // and a reloaded finding then failed to merge with a fresh sighting of itself.
        builder.discriminator(str(m, "discriminator"));

        Finding finding = Finding.from(builder.build(), parseInstant(str(m, "firstSeen")));
        Set<String> tags = new LinkedHashSet<>();
        if (m.get("tags") instanceof List<?> tagList) {
            tagList.forEach(t -> tags.add(String.valueOf(t)));
        }
        finding.restore(
                parseInstant(str(m, "lastSeen")),
                (int) num(m, "occurrences", 1),
                Boolean.TRUE.equals(m.get("falsePositive")),
                str(m, "note"),
                tags);
        return finding;
    }

    private static List<Object> markersToList(List<MarkerRange> markers) {
        List<Object> out = new ArrayList<>(markers.size());
        for (MarkerRange r : markers) {
            out.add(List.of((long) r.start(), (long) r.end()));
        }
        return out;
    }

    private static List<MarkerRange> markersFromList(Object raw) {
        List<MarkerRange> out = new ArrayList<>();
        if (!(raw instanceof List<?> list)) {
            return out;
        }
        for (Object item : list) {
            if (item instanceof List<?> pair && pair.size() == 2
                    && pair.get(0) instanceof Number start && pair.get(1) instanceof Number end) {
                try {
                    out.add(new MarkerRange(start.intValue(), end.intValue()));
                } catch (IllegalArgumentException ignored) {
                    // Skip a corrupt range rather than dropping the whole finding.
                }
            }
        }
        return out;
    }

    private static String str(Map<String, Object> m, String key) {
        Object v = m.get(key);
        return (v == null) ? "" : v.toString();
    }

    private static long num(Map<String, Object> m, String key, long fallback) {
        Object v = m.get(key);
        return (v instanceof Number n) ? n.longValue() : fallback;
    }

    private static Instant parseInstant(String text) {
        try {
            return Instant.parse(text);
        } catch (RuntimeException e) {
            return Instant.EPOCH;
        }
    }
}
