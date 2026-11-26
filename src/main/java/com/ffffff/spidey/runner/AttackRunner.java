package com.ffffff.spidey.runner;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbePolicy;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.probe.ResponseDiff;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Fires one checklist item's payloads at one endpoint, and diffs what comes back.
 *
 * <p>Scoped to a single item on purpose: the tester selects a row, sees the exact requests,
 * confirms, and gets a table. There is no "run everything" path and no background trigger.
 *
 * <p>Attack mode relaxes the read-only and payload rules, because those are the point. It does
 * not relax the mode itself or Burp's target scope, both re-checked per request.
 *
 * <p>Free of Burp: requests go out through {@link Transport}, so this class is tested end to end
 * over real sockets. That is how the session-dropping bug in the first version would have been
 * caught, and it is what now proves the fix.
 */
public final class AttackRunner {

    private final Transport transport;
    private final ScopeGate scope;
    private final SpideyAuditLog audit;
    private final MinerLog.Tagged log;

    public AttackRunner(Transport transport, ScopeGate scope, SpideyAuditLog audit, MinerLog.Tagged log) {
        this.transport = transport;
        this.scope = scope;
        this.audit = audit;
        this.log = log;
    }

    /** One payload's outcome, with the comparison against the baseline already made. */
    public record Row(ProbeRequest request, int status, int length, long millis,
                      ResponseDiff.Verdict verdict) {
    }

    public record Result(List<Row> rows, int sent, int refused, int failed, String note) {

        public Result {
            rows = rows == null ? List.of() : List.copyOf(rows);
            note = note == null ? "" : note;
        }

        /** Rows whose response differed from the baseline - the ones worth opening. */
        public List<Row> interesting() {
            return rows.stream().filter(r -> r.verdict().interesting()).toList();
        }
    }

    /**
     * Runs a plan.
     *
     * <p>The baseline goes first and its live response is the reference for everything after.
     * If the baseline cannot be sent there is nothing to compare against, so the run stops
     * rather than producing a table of meaningless verdicts.
     */
    public Result run(AttackPlanner.Plan plan, Mode mode, Cancellation cancellation,
                      Consumer<String> progress) {
        if (plan.isEmpty() || plan.baseline() == null) {
            return new Result(List.of(), 0, 0, 0, plan.warning());
        }

        progress.accept("sending baseline");
        Outcome baseline = send(plan.baseline(), mode, cancellation, "attack-baseline");
        if (baseline.response() == null) {
            return new Result(List.of(), 0, baseline.refused() ? 1 : 0, baseline.refused() ? 0 : 1,
                    baseline.refused()
                            ? "The baseline was refused (" + baseline.reason() + "), so nothing "
                            + "can be compared. Check scope and that Attack mode is on."
                            : "The baseline request got no response, so nothing can be compared.");
        }

        List<Row> rows = new ArrayList<>();
        int sent = 1;
        int refused = 0;
        int failed = 0;
        Transport.Response reference = baseline.response();

        for (int i = 0; i < plan.size(); i++) {
            if (cancellation.isCancelled()) {
                break;
            }
            ProbeRequest request = plan.requests().get(i);
            progress.accept("payload " + (i + 1) + "/" + plan.size() + "  " + request.reason());

            Outcome outcome = send(request, mode, cancellation, "attack");
            if (outcome.refused()) {
                refused++;
                continue;
            }
            if (outcome.response() == null) {
                failed++;
                continue;
            }
            sent++;
            Transport.Response response = outcome.response();
            ResponseDiff.Verdict verdict = ResponseDiff.compare(
                    reference.status(), reference.length(), reference.body(),
                    response.status(), response.length(), response.body(),
                    reference.millis(), response.millis(),
                    header(reference, "Location"), header(response, "Location"), request.payload());
            rows.add(new Row(request, response.status(), response.length(), response.millis(), verdict));
        }

        long flagged = rows.stream().filter(r -> r.verdict().interesting()).count();
        log.info("attack run: " + sent + " sent, " + flagged + " differed from baseline");
        String note = flagged == 0 ? "No response differed from the baseline." : flagged + " responses differed.";
        if (reference.status() == 401 || reference.status() == 403) {
            // A guarded baseline makes "nothing differed" meaningless: every payload hit the
            // same wall. Say so rather than report a clean result.
            note += " Note: the baseline itself returned " + reference.status()
                    + ", so the session in the observed request may have expired. Refresh it "
                    + "(browse the endpoint again and re-run Analyze) before trusting this result.";
        }
        if (!plan.warning().isBlank()) {
            note += " " + plan.warning();
        }
        return new Result(rows, sent, refused, failed, note);
    }

    private record Outcome(Transport.Response response, boolean refused, String reason) {
    }

    private Outcome send(ProbeRequest request, Mode mode, Cancellation cancellation, String source) {
        ProbePolicy.Decision decision = ProbePolicy.checkAttack(request, mode, scope.inScope(request.url()));
        if (!decision.allowed()) {
            audit.refused(request, decision.reason(), source);
            return new Outcome(null, true, decision.reason());
        }
        try {
            Transport.Response response = transport.send(withMarker(request), cancellation);
            if (response == null) {
                audit.failed(request, "no response", source);
                return new Outcome(null, false, "no response");
            }
            audit.sent(request, response.status(), source);
            return new Outcome(response, false, "");
        } catch (Cancellation.CancelledException e) {
            throw e;
        } catch (RuntimeException e) {
            audit.failed(request, String.valueOf(e.getMessage()), source);
            return new Outcome(null, false, String.valueOf(e.getMessage()));
        }
    }

    /** Marks the request so it is identifiable in Burp's own history as spidEy's, not a human's. */
    private static ProbeRequest withMarker(ProbeRequest request) {
        java.util.Map<String, String> headers = new java.util.LinkedHashMap<>(request.headers());
        headers.put("X-Spidey-Attack", request.probeId());
        return request.withHeaders(headers);
    }

    private static String header(Transport.Response response, String name) {
        for (var e : response.headers().entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return e.getValue();
            }
        }
        return "";
    }
}
