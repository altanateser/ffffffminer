package com.ffffff.miner.oast;

import com.ffffff.miner.Branding;
import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

/**
 * Chooses an out-of-band provider, hands out payloads, and correlates hits back to the
 * probes that caused them.
 *
 * <p>The correlation half is the part that has to be right. An interaction arrives
 * seconds or minutes after the request that triggered it, long after the scan has moved
 * on, so a pending probe has to survive independently and carry enough context to produce
 * a meaningful finding when its callback finally lands.
 */
public final class OastService implements AutoCloseable {

    /** A payload that has been issued and is waiting to see if anything contacts it. */
    private record PendingProbe(String correlationId, String description, String url,
                                EvidenceRef ref, Severity severity, Instant issuedAt) {
    }

    public final SettingDefinition<String> providerId;
    public final SettingDefinition<String> customDomain;
    public final SettingDefinition<Integer> probeTtlMinutes;

    private final Map<String, PendingProbe> pending = new ConcurrentHashMap<>();
    private final SettingsRegistry registry;
    private final FindingSink sink;
    private final MinerLog.Tagged log;
    private final CollaboratorProvider collaborator;

    private volatile OastProvider active = OastProvider.disabled();
    private ScheduledExecutorService poller;

    public OastService(burp.api.montoya.MontoyaApi api, SettingsRegistry registry,
                       FindingSink sink, MinerLog.Tagged log) {
        this.registry = registry;
        this.sink = sink;
        this.log = log;
        this.collaborator = new CollaboratorProvider(api, log);

        SettingsRegistry.Registrar oast = registry.claim("fm.oast.");
        oast.section("oast", "Out-of-band detection");

        providerId = oast.add(SettingDefinition.enumerated(
                "fm.oast.provider", "auto",
                List.of("auto", "collaborator", "custom-domain", "none"),
                "Out-of-band provider",
                "Blind findings - SSRF, blind injection - need somewhere for the target to "
                        + "call back to. Collaborator is Professional-only; on Community use a "
                        + "domain you control. AUTO picks Collaborator if available, then a "
                        + "configured custom domain, then nothing."));

        customDomain = oast.add(SettingDefinition.string(
                "fm.oast.custom-domain", "",
                "Your out-of-band domain",
                "A domain with a wildcard DNS record pointing at a logger you run. Unique "
                        + "subdomains are generated under it, with the probe identifier in the "
                        + "hostname so a DNS log line alone tells you which check fired. Hits "
                        + "cannot be polled, so findings say the probe was sent rather than "
                        + "claiming it was confirmed."));

        probeTtlMinutes = oast.add(SettingDefinition.integer(
                "fm.oast.probe-ttl-minutes", 30, 1, 1440,
                "How long to wait for a callback (minutes)",
                "Interactions often arrive long after the scan finished - a queued job or a "
                        + "scheduled task may fire hours later. Probes older than this are "
                        + "forgotten."));
    }

    /** Selects a provider and starts polling. */
    public void start() {
        active = choose();
        active.start();
        log.info("out-of-band provider: " + active.displayName()
                + (active.isAvailable() ? "" : " (unavailable - blind checks will not confirm)"));

        if (!active.isAvailable()) {
            return;
        }
        poller = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, Branding.THREAD_PREFIX + "oast");
            t.setDaemon(true);
            return t;
        });
        long seconds = Math.max(5, active.pollInterval().toSeconds());
        poller.scheduleWithFixedDelay(this::pollOnce, seconds, seconds, TimeUnit.SECONDS);
    }

    private OastProvider choose() {
        String configured = registry.get(providerId);
        String domain = registry.get(customDomain);

        return switch (configured) {
            case "collaborator" -> collaborator;
            case "custom-domain" -> new CustomDomainProvider(domain, log);
            case "none" -> OastProvider.disabled();
            default -> {
                if (collaborator.isAvailable()) {
                    yield collaborator;
                }
                CustomDomainProvider custom = new CustomDomainProvider(domain, log);
                yield custom.isAvailable() ? custom : OastProvider.disabled();
            }
        };
    }

    public boolean isAvailable() {
        return active.isAvailable();
    }

    public String providerName() {
        return active.displayName();
    }

    /**
     * Issues a payload and registers the probe for later correlation.
     *
     * @param description what the probe is testing, used in the finding if it fires
     */
    public Optional<OastProvider.OastPayload> issue(String description, String url,
                                                    EvidenceRef ref, Severity severity) {
        String correlationId = "am" + Long.toString(
                Math.abs(java.util.concurrent.ThreadLocalRandom.current().nextLong()), 36)
                .substring(0, 8);

        Optional<OastProvider.OastPayload> payload = active.newPayload(correlationId);
        payload.ifPresent(p -> pending.put(correlationId,
                new PendingProbe(correlationId, description, url, ref, severity, Instant.now())));
        return payload;
    }

    /** Polls once and reports anything that arrived. Also expires stale probes. */
    void pollOnce() {
        try {
            for (OastProvider.OastInteraction interaction : active.poll()) {
                PendingProbe probe = pending.get(interaction.correlationId());
                if (probe == null) {
                    // A hit we cannot attribute is still worth surfacing - it may be from
                    // a probe issued in a previous session.
                    log.info("unattributed out-of-band interaction from "
                            + interaction.remoteAddress() + " (" + interaction.type() + ")");
                    continue;
                }
                report(probe, interaction);
                pending.remove(interaction.correlationId());
            }
            expireStale();
        } catch (Throwable t) {
            log.warn("out-of-band poll failed", t);
        }
    }

    private void expireStale() {
        Duration ttl = Duration.ofMinutes(registry.get(probeTtlMinutes));
        Instant cutoff = Instant.now().minus(ttl);
        pending.entrySet().removeIf(entry -> entry.getValue().issuedAt().isBefore(cutoff));
    }

    private void report(PendingProbe probe, OastProvider.OastInteraction interaction) {
        sink.accept(FindingDraft.of(FindingType.SCOPED_SSRF, probe.ref())
                .title("Out-of-band interaction: " + probe.description())
                .discriminator("oast " + probe.description() + " " + probe.url())
                .severity(probe.severity())
                .confidence(Confidence.CERTAIN)
                .detail("The target contacted a domain that only this scan knew about.\n\n"
                        + "Probe: " + probe.description() + "\n"
                        + "Target: " + probe.url() + "\n"
                        + "Interaction: " + interaction.type() + " from "
                        + interaction.remoteAddress() + "\n\n"
                        + "An out-of-band callback is direct proof: the payload domain was "
                        + "generated for this probe alone, so nothing else could have caused "
                        + "the lookup.")
                .attribute("interactionType", interaction.type().name())
                .attribute("remoteAddress", interaction.remoteAddress())
                .evidence(Evidence.of(interaction.domain(), "payload domain contacted"))
                .build());
        log.info("out-of-band hit for " + probe.description() + " from " + interaction.remoteAddress());
    }

    public int pendingCount() {
        return pending.size();
    }

    @Override
    public void close() {
        if (poller != null) {
            poller.shutdownNow();
        }
        try {
            active.stop();
        } catch (RuntimeException e) {
            log.debug("provider stop failed: " + e);
        }
        if (!pending.isEmpty()) {
            log.info(pending.size() + " out-of-band probe(s) were still pending at shutdown; "
                    + "check your logs for late callbacks");
        }
    }
}
