package com.ffffff.spidey.runner;

import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.probe.ProbeObservation;
import com.ffffff.spidey.probe.ProbePolicy;
import com.ffffff.spidey.probe.ProbeRequest;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;

/**
 * Sends the safe-active probe plan, and refuses anything the policy declines.
 *
 * <p>Every outbound request in spidEy passes through here, and here is the only place any of
 * it happens. Three things are enforced per request, in order, and none of them is
 * configurable: the mode, Burp's own target scope, and {@link ProbePolicy}. The policy has
 * already been applied when the plan was built; it is applied again at send time because scope
 * can change between planning and sending, and because a guard that runs once is a guard that
 * eventually runs zero times.
 *
 * <p>Rate limiting is delegated to the project's existing {@code HostFairnessLimiter} through
 * {@link MinerHttpClient}, which backs off when a host answers 429 or 503. That is better than
 * a fixed throttle: it adapts to what the target will actually tolerate rather than to a number
 * someone guessed.
 */
public final class ProbeRunner {

    private final Transport transport;
    private final ScopeGate scope;
    private final SpideyAuditLog audit;
    private final MinerLog.Tagged log;

    public ProbeRunner(Transport transport, ScopeGate scope, SpideyAuditLog audit, MinerLog.Tagged log) {
        this.transport = transport;
        this.scope = scope;
        this.audit = audit;
        this.log = log;
    }

    /** What a run did. */
    public record Result(int sent, int refused, int failed, List<ProbeObservation> observations) {

        public Result {
            observations = observations == null ? List.of() : List.copyOf(observations);
        }
    }

    /**
     * Runs a plan.
     *
     * @param mode        current mode; every request is checked against it individually so a
     *                    switch to Passive mid-run takes effect on the next request
     * @param cancellation the kill switch
     */
    public Result run(List<ProbeRequest> plan, Mode mode, Cancellation cancellation,
                      Consumer<String> progress) {
        int sent = 0;
        int refused = 0;
        int failed = 0;
        List<ProbeObservation> observations = new ArrayList<>();

        for (int i = 0; i < plan.size(); i++) {
            if (cancellation.isCancelled()) {
                break;
            }
            ProbeRequest request = plan.get(i);

            boolean inScope = scope.inScope(request.url());
            ProbePolicy.Decision decision = ProbePolicy.check(request, mode, inScope);
            if (!decision.allowed()) {
                audit.refused(request, decision.reason(), "probe");
                refused++;
                continue;
            }

            progress.accept("probe " + (i + 1) + "/" + plan.size() + "  " + request.summary());

            try {
                Transport.Response response = transport.send(withMarker(request), cancellation);
                if (response == null) {
                    audit.failed(request, "no response", "probe");
                    failed++;
                    continue;
                }
                audit.sent(request, response.status(), "probe");
                sent++;
                observations.add(observe(request, response));
            } catch (Cancellation.CancelledException e) {
                break;
            } catch (RuntimeException e) {
                audit.failed(request, String.valueOf(e.getMessage()), "probe");
                failed++;
            }
        }
        log.info("probes: " + sent + " sent, " + refused + " refused, " + failed + " failed");
        return new Result(sent, refused, failed, observations);
    }

    private static ProbeObservation observe(ProbeRequest request, Transport.Response response) {
        Map<String, String> interesting = new java.util.LinkedHashMap<>();
        String contentType = "";
        for (Map.Entry<String, String> header : response.headers().entrySet()) {
            String name = header.getKey().toLowerCase(java.util.Locale.ROOT);
            if (name.equals("content-type")) {
                contentType = header.getValue();
            }
            // Only the headers a probe is actually asking about are retained.
            if (name.startsWith("access-control-") || name.equals("allow")
                    || name.equals("x-powered-by") || name.equals("server")
                    || name.equals("www-authenticate")) {
                interesting.put(header.getKey(), header.getValue());
            }
        }
        // Enough of the body to read an OpenAPI path list or a robots file, not a whole download.
        String bodyHead = response.body().length() > 32_768 ? response.body().substring(0, 32_768) : response.body();
        return new ProbeObservation(request, response.status(), contentType, response.length(),
                interesting, bodyHead);
    }

    /** Marks the request in Burp's own history, so a tester can see spidEy sent it. */
    private static ProbeRequest withMarker(ProbeRequest request) {
        Map<String, String> headers = new java.util.LinkedHashMap<>(request.headers());
        headers.put("X-Spidey-Probe", request.probeId());
        return request.withHeaders(headers);
    }
}
