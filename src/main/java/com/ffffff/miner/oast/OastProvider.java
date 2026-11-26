package com.ffffff.miner.oast;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * A source of out-of-band interaction domains.
 *
 * <p>Burp Collaborator is Professional-only, and several genuinely useful checks - blind
 * SSRF, blind injection, scoped SSRF - need somewhere for a target to call back to. On
 * Community that capability would simply be missing, so it is abstracted: the engine asks
 * for a payload and later asks whether anything hit it, and does not care which service
 * is behind that.
 *
 * <p>Implementations must be safe to call from several scan threads at once.
 */
public interface OastProvider {

    /** Short identifier used in settings and logs. */
    String id();

    String displayName();

    /**
     * Whether this provider can currently issue payloads.
     *
     * <p>Checked before use rather than assumed: a provider whose service is unreachable
     * must degrade to "no OAST" rather than silently minting domains that can never
     * report a hit.
     */
    boolean isAvailable();

    /** Starts the provider. Safe to call more than once. */
    void start();

    void stop();

    /**
     * Issues a domain for one probe.
     *
     * @param correlationId caller's identifier, so a hit can be traced back to the probe
     *                      that caused it
     * @return the payload, or empty if the provider cannot issue one
     */
    Optional<OastPayload> newPayload(String correlationId);

    /**
     * Fetches interactions seen since the last poll.
     *
     * <p>Never throws: a polling failure is expected, and losing an interaction is better
     * than aborting a scan.
     */
    List<OastInteraction> poll();

    /** How often {@link #poll()} should be called. */
    default java.time.Duration pollInterval() {
        return java.time.Duration.ofSeconds(10);
    }

    /**
     * A domain a target can be induced to contact.
     *
     * @param domain        the hostname to inject
     * @param correlationId what the caller passed to {@link #newPayload}
     * @param issuedAt      when it was minted, so stale probes can be expired
     */
    record OastPayload(String domain, String correlationId, Instant issuedAt) {

        /** A URL form, for probes that need one. */
        public String httpUrl() {
            return "http://" + domain + "/";
        }
    }

    /** Something contacted a payload domain. */
    record OastInteraction(String domain, String correlationId, Type type,
                           String remoteAddress, Instant at, String detail) {

        public enum Type {
            DNS, HTTP, HTTPS, SMTP, OTHER
        }
    }

    /**
     * The provider used when OAST is switched off.
     *
     * <p>Returning a working object rather than null is deliberate: every OAST-dependent
     * check then degrades to "no interaction observed" with no null handling anywhere.
     */
    static OastProvider disabled() {
        return new OastProvider() {
            @Override
            public String id() {
                return "none";
            }

            @Override
            public String displayName() {
                return "Disabled";
            }

            @Override
            public boolean isAvailable() {
                return false;
            }

            @Override
            public void start() {
            }

            @Override
            public void stop() {
            }

            @Override
            public Optional<OastPayload> newPayload(String correlationId) {
                return Optional.empty();
            }

            @Override
            public List<OastInteraction> poll() {
                return List.of();
            }
        };
    }
}
