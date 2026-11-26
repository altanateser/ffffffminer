package com.ffffff.miner.param.mutate;

import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.ParamSettings;
import com.ffffff.miner.param.fingerprint.ResponseFeatures;
import com.ffffff.miner.param.fingerprint.ResponseGroup;
import com.ffffff.miner.store.LiveEvidenceRef;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

/**
 * Tests for server-side prototype pollution.
 *
 * <p>Published after param-miner's core work and absent from it. In a JavaScript back end,
 * a request that merges user input into an object can reach {@code Object.prototype}
 * through a {@code __proto__} or {@code constructor.prototype} key. Once polluted, the
 * injected property appears on <em>every</em> object in the process - which is both the
 * impact and, usefully, the detection signal.
 *
 * <p>Detection uses side effects that are observable without executing anything: setting a
 * property that changes how the server itself behaves. The classic is
 * {@code status}/{@code statusCode}, which many frameworks read off an object when
 * building a response - if injecting it changes the status code of an unrelated request,
 * the prototype really was polluted.
 *
 * <p>Every probe is followed by an explicit clean-up attempt, and the finding says plainly
 * that pollution may persist. That matters: this is one of the few checks that can leave a
 * production process in a changed state.
 */
public final class PrototypePollutionScan {

    /** Payload shapes, covering the parsers that block one but not another. */
    private record Payload(String description, String json) {
    }

    private final MinerHttpClient http;
    private final ParamSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public PrototypePollutionScan(MinerHttpClient http, ParamSettings settings,
                                  FindingSink sink, MinerLog.Tagged log) {
        this.http = http;
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder("param.prototype-pollution", "Server-side prototype pollution")
                .group(FindingType.Group.PARAM_MINING)
                .order(34)
                .requires(ScanDescriptor.Requirement.REQUEST)
                .settingsPrefix("fm.param.")
                .description("Tests whether a JSON body can reach Object.prototype. Note that "
                        + "a successful injection changes process-wide state on the target; "
                        + "the scan attempts clean-up and says so in the finding.")
                .launcher(this::run)
                .build();
    }

    private void run(ScanRequest request) {
        for (ScanTarget target : request.targets()) {
            request.handle().cancellation().check();
            testOne(target, request);
            request.handle().advance();
        }
    }

    private void testOne(ScanTarget target, ScanRequest request) {
        HttpRequest base = target.message().request();
        MinerHttpClient.Budget budget = new MinerHttpClient.Budget(
                request.settings().integer(settings.maxRequestsPerScan));
        int timeout = 15_000;

        String canary = "am" + Integer.toHexString(
                (target.url() + System.nanoTime()).hashCode());

        // Baseline first: without knowing what is stable, a changed status means nothing.
        ResponseGroup baseline = new ResponseGroup();
        for (int i = 0; i < 3; i++) {
            request.handle().cancellation().check();
            Optional<HttpRequestResponse> response =
                    http.send(base, target.host(), timeout, budget, request.handle().cancellation());
            if (response.isEmpty()) {
                return;
            }
            baseline.add(ResponseFeatures.of(response.get(), canary));
        }
        if (baseline.strength() < 6) {
            log.debug("target too unstable for prototype pollution testing: " + target.url());
            return;
        }

        List<Payload> payloads = List.of(
                new Payload("__proto__ object",
                        "{\"__proto__\":{\"" + canary + "\":\"" + canary + "\",\"status\":510}}"),
                new Payload("constructor.prototype",
                        "{\"constructor\":{\"prototype\":{\"" + canary + "\":\"" + canary
                                + "\",\"status\":510}}}"),
                new Payload("__proto__ dotted key",
                        "{\"__proto__.status\":510,\"__proto__." + canary + "\":\"" + canary + "\"}"));

        request.handle().setTotal(payloads.size());

        for (Payload payload : payloads) {
            request.handle().cancellation().check();
            request.handle().advance();
            try {
                if (probe(target, request, base, payload, canary, baseline, timeout, budget)) {
                    return;
                }
            } catch (MinerHttpClient.BudgetExhaustedException e) {
                return;
            }
        }
    }

    private boolean probe(ScanTarget target, ScanRequest request, HttpRequest base,
                          Payload payload, String canary, ResponseGroup baseline,
                          int timeout, MinerHttpClient.Budget budget) {
        HttpRequest polluting = base
                .withBody(payload.json())
                .withUpdatedHeader("Content-Type", "application/json");
        if (base.method().equalsIgnoreCase("GET")) {
            polluting = polluting.withMethod("POST");
        }

        Optional<HttpRequestResponse> injected = http.send(polluting, target.host(), timeout,
                budget, request.handle().cancellation());
        if (injected.isEmpty()) {
            return false;
        }

        // The signal is not the injecting response - it is whether a *later, unrelated*
        // request now behaves differently, which is what prototype pollution means.
        Optional<HttpRequestResponse> after = http.send(base, target.host(), timeout,
                budget, request.handle().cancellation());
        if (after.isEmpty()) {
            return false;
        }

        ResponseFeatures features = ResponseFeatures.of(after.get(), canary);
        boolean changed = !baseline.matches(features);
        boolean statusChanged = features.value(ResponseFeatures.Feature.STATUS_CODE) == 510;
        boolean canaryReflected = MinerHttpClient.bodyOf(after.get()).contains(canary);

        if (!changed) {
            return false;
        }

        // Confirm by repeating: a one-off difference is far more likely to be noise than
        // a polluted prototype.
        Optional<HttpRequestResponse> confirm = http.send(base, target.host(), timeout,
                budget, request.handle().cancellation());
        boolean persists = confirm.isPresent()
                && !baseline.matches(ResponseFeatures.of(confirm.get(), canary));

        cleanUp(target, request, base, canary, timeout, budget);

        if (!persists) {
            return false;
        }
        report(target, payload, canary, statusChanged, canaryReflected, after.get(),
                baseline.differences(features));
        return true;
    }

    /**
     * Attempts to undo the pollution.
     *
     * <p>Best effort - whether it works depends entirely on the application - but leaving
     * a target's shared prototype modified without even trying would be indefensible.
     */
    private void cleanUp(ScanTarget target, ScanRequest request, HttpRequest base,
                         String canary, int timeout, MinerHttpClient.Budget budget) {
        String undo = "{\"__proto__\":{\"" + canary + "\":null,\"status\":null},"
                + "\"constructor\":{\"prototype\":{\"" + canary + "\":null,\"status\":null}}}";
        try {
            HttpRequest request2 = base.withBody(undo)
                    .withUpdatedHeader("Content-Type", "application/json");
            if (base.method().equalsIgnoreCase("GET")) {
                request2 = request2.withMethod("POST");
            }
            http.send(request2, target.host(), timeout, budget, request.handle().cancellation());
        } catch (RuntimeException e) {
            log.warn("prototype pollution clean-up failed on " + target.url()
                    + "; the injected property may still be set", e);
        }
    }

    private void report(ScanTarget target, Payload payload, String canary, boolean statusChanged,
                        boolean canaryReflected, HttpRequestResponse evidence,
                        List<String> differences) {
        List<Evidence> rows = new ArrayList<>();
        rows.add(Evidence.of(payload.json(), payload.description()));
        if (statusChanged) {
            rows.add(Evidence.of("status 510", "injected status appeared on an unrelated request"));
        }
        if (canaryReflected) {
            rows.add(Evidence.of(canary, "injected property reflected in a later response"));
        }
        for (String difference : differences) {
            rows.add(Evidence.of(difference, "response change"));
        }

        sink.accept(FindingDraft.of(FindingType.SERVER_SIDE_INJECTION, new LiveEvidenceRef(evidence))
                .title("Server-side prototype pollution")
                .discriminator("proto " + payload.description())
                .severity(Severity.HIGH)
                .confidence(statusChanged ? Confidence.FIRM : Confidence.TENTATIVE)
                .detail("A JSON body containing " + payload.description() + " changed the "
                        + "behaviour of a **subsequent, unrelated** request.\n\nThat is the "
                        + "signature of prototype pollution: the injected property attached to "
                        + "Object.prototype and is now visible to every object in the process. "
                        + "Depending on which property the application reads, this can escalate "
                        + "to privilege bypass or remote code execution.\n\nThe change was "
                        + "confirmed by repeating the unmodified request.\n\n"
                        + "**The scan attempted to reset the injected properties afterwards, but "
                        + "cannot guarantee it succeeded. If this is a production system, treat "
                        + "the process as having modified global state until it is restarted.**")
                .attribute("payload", payload.description())
                .attribute("canary", canary)
                .evidence(rows)
                .build());
        log.warn("prototype pollution confirmed on " + target.url()
                + " - global state on the target may have been modified");
    }
}
