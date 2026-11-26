package com.ffffff.spidey.runner;

import com.ffffff.spidey.model.PayloadResult;
import com.ffffff.spidey.probe.ProbeRequest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Folds one run's responses into a result per payload.
 *
 * <p>A payload is usually tried in several places - every parameter, the filename, a path
 * segment - and one of them answering differently is the signal, so the result is per payload
 * with a line per place. The tester's verdict on a payload is carried over untouched: a rerun
 * refreshes what was seen, never what was decided.
 */
public final class PayloadResults {

    private PayloadResults() {
    }

    /**
     * @param plannedByPayload each payload, with the requests this run sent for it
     * @param outcome        the run
     * @param previous       the results so far for this item
     */
    public static Map<String, PayloadResult> merge(Map<com.ffffff.spidey.model.Payload, List<ProbeRequest>> plannedByPayload,
                                                   AttackRunner.Result outcome,
                                                   Map<String, PayloadResult> previous, Instant now) {
        Map<String, PayloadResult> out = new LinkedHashMap<>(previous);
        for (Map.Entry<com.ffffff.spidey.model.Payload, List<ProbeRequest>> entry : plannedByPayload.entrySet()) {
            List<ProbeRequest> planned = entry.getValue();
            if (planned.isEmpty()) {
                continue;
            }
            List<AttackRunner.Row> rows = outcome.rows().stream()
                    .filter(r -> planned.contains(r.request()))
                    .toList();
            List<String> lines = new ArrayList<>();
            for (AttackRunner.Row row : rows) {
                lines.add((row.verdict().interesting() ? "differs  " : "same     ") + place(row.request())
                        + "  ·  " + row.status() + "  ·  " + row.length() + " B  ·  " + row.verdict().summary());
            }
            int missing = planned.size() - rows.size();
            if (missing > 0) {
                lines.add(missing + " not sent (refused, failed or cancelled)");
            }
            PayloadResult.Run run = rows.isEmpty() ? PayloadResult.Run.FAILED
                    : rows.stream().anyMatch(r -> r.verdict().interesting())
                    ? PayloadResult.Run.DIFFERED : PayloadResult.Run.NO_EFFECT;
            com.ffffff.spidey.model.Payload payload = entry.getKey();
            PayloadResult prior = PayloadResult.lookup(out, payload);
            if (prior != null) {
                out.remove(prior.key());
            }
            out.put(PayloadResult.keyOf(payload), prior == null
                    ? new PayloadResult(payload.name(), payload.value(), run, lines, now, null, null)
                    : new PayloadResult(payload.name(), payload.value(), run, lines, now, prior.verdict(),
                    prior.verdictAt()));
        }
        return out;
    }

    /** Where a request put its payload, from the planner's reason text. */
    static String place(ProbeRequest request) {
        String reason = request.reason();
        int dash = reason.lastIndexOf(" — ");
        String tail = dash < 0 ? reason : reason.substring(dash + 3);
        int into = tail.lastIndexOf(" into ");
        if (into >= 0) {
            return tail.substring(into + " into ".length());
        }
        int as = tail.lastIndexOf(" sent as the ");
        if (as >= 0) {
            return tail.substring(as + " sent as the ".length());
        }
        return tail.endsWith("added to the JSON body") ? "new JSON body field" : tail;
    }
}
