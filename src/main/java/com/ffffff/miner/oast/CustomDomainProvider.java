package com.ffffff.miner.oast;

import com.ffffff.miner.logging.MinerLog;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Out-of-band payloads on a domain the user controls.
 *
 * <p>The Community answer that needs no third party. You point a wildcard DNS record at a
 * logger you run - a DNS server, a Burp Collaborator server of your own, or anything that
 * records lookups - and this mints unique subdomains under it.
 *
 * <p>{@link #poll()} returns nothing by design: there is no API to poll, so hits are
 * confirmed by looking at your own logs. That makes it deliberately weaker than a polling
 * provider, and the finding text says so rather than implying an interaction was verified.
 * It is still the right default for engagements where sending callbacks to a shared public
 * service is not acceptable.
 */
public final class CustomDomainProvider implements OastProvider {

    private final String rootDomain;
    private final MinerLog.Tagged log;
    private final AtomicLong counter = new AtomicLong();
    private final String sessionTag;

    public CustomDomainProvider(String rootDomain, MinerLog.Tagged log) {
        this.rootDomain = normalise(rootDomain);
        this.log = log;
        // Distinguishes this session's probes from a previous run's in the same log.
        this.sessionTag = Long.toString(
                Math.abs(java.util.concurrent.ThreadLocalRandom.current().nextInt()), 36);
    }

    @Override
    public String id() {
        return "custom-domain";
    }

    @Override
    public String displayName() {
        return rootDomain.isEmpty()
                ? "Custom domain (not configured)"
                : "Custom domain (" + rootDomain + ")";
    }

    @Override
    public boolean isAvailable() {
        return !rootDomain.isEmpty();
    }

    @Override
    public void start() {
        if (isAvailable()) {
            log.info("out-of-band payloads will use *." + rootDomain
                    + " - check your own DNS logs for hits; this provider cannot poll");
        }
    }

    @Override
    public void stop() {
    }

    @Override
    public Optional<OastPayload> newPayload(String correlationId) {
        if (!isAvailable()) {
            return Optional.empty();
        }
        // The correlation id is embedded in the hostname, so a DNS log line alone is
        // enough to identify which probe caused it.
        String label = sanitiseLabel(correlationId) + counter.incrementAndGet() + sessionTag;
        return Optional.of(new OastPayload(label + "." + rootDomain, correlationId, Instant.now()));
    }

    @Override
    public List<OastInteraction> poll() {
        // No API to poll. Returning empty means dependent checks report the probe as sent
        // and unconfirmed, rather than claiming a negative result they cannot support.
        return List.of();
    }

    /** DNS labels are limited to 63 characters and a restricted alphabet. */
    static String sanitiseLabel(String raw) {
        if (raw == null || raw.isBlank()) {
            return "p";
        }
        StringBuilder out = new StringBuilder(Math.min(raw.length(), 20));
        for (int i = 0; i < raw.length() && out.length() < 20; i++) {
            char c = Character.toLowerCase(raw.charAt(i));
            if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
                out.append(c);
            }
        }
        if (out.length() == 0 || Character.isDigit(out.charAt(0))) {
            out.insert(0, 'p');
        }
        return out.toString();
    }

    private static String normalise(String domain) {
        if (domain == null) {
            return "";
        }
        String value = domain.trim().toLowerCase(java.util.Locale.ROOT);
        value = value.replaceFirst("^https?://", "");
        value = value.replaceFirst("^\\*\\.", "");
        value = value.replaceAll("[/\\s].*$", "");
        value = value.replaceFirst("^\\.", "").replaceFirst("\\.$", "");
        return value.contains(".") ? value : "";
    }
}
