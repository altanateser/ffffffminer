package com.ffffff.miner.oast;

import burp.api.montoya.MontoyaApi;
import com.ffffff.miner.logging.MinerLog;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Burp Collaborator, used when running under Professional.
 *
 * <p>Everything here is guarded with {@code catch (Throwable)} rather than
 * {@code catch (Exception)}. On Community the Collaborator API may be absent rather than
 * merely restricted, which surfaces as {@code NoClassDefFoundError} - an {@code Error},
 * not an {@code Exception} - and an uncaught one during extension load would kill the
 * whole extension rather than just this provider.
 */
public final class CollaboratorProvider implements OastProvider {

    private final MontoyaApi api;
    private final MinerLog.Tagged log;
    private final Map<String, String> correlationByPayload = new ConcurrentHashMap<>();

    private volatile Object client;
    private volatile boolean available;
    private volatile boolean attempted;

    public CollaboratorProvider(MontoyaApi api, MinerLog.Tagged log) {
        this.api = api;
        this.log = log;
    }

    @Override
    public String id() {
        return "collaborator";
    }

    @Override
    public String displayName() {
        return "Burp Collaborator (Professional only)";
    }

    @Override
    public boolean isAvailable() {
        if (!attempted) {
            start();
        }
        return available;
    }

    @Override
    public synchronized void start() {
        if (attempted) {
            return;
        }
        attempted = true;
        try {
            client = api.collaborator().createClient();
            available = client != null;
            if (available) {
                log.info("Burp Collaborator is available and will be used for out-of-band checks");
            }
        } catch (Throwable t) {
            // Expected on Community. Not an error the user needs to see as a failure.
            available = false;
            log.debug("Collaborator is unavailable (expected on Community): " + t);
        }
    }

    @Override
    public void stop() {
        client = null;
        available = false;
    }

    @Override
    public Optional<OastPayload> newPayload(String correlationId) {
        if (!isAvailable()) {
            return Optional.empty();
        }
        try {
            Object payload = client.getClass()
                    .getMethod("generatePayload", Class.forName(
                            "burp.api.montoya.collaborator.PayloadOption").arrayType())
                    .invoke(client, (Object) java.lang.reflect.Array.newInstance(
                            Class.forName("burp.api.montoya.collaborator.PayloadOption"), 0));

            String domain = String.valueOf(payload.getClass()
                    .getMethod("toString").invoke(payload));
            correlationByPayload.put(domain, correlationId);
            return Optional.of(new OastPayload(domain, correlationId, Instant.now()));
        } catch (Throwable t) {
            log.debug("could not mint a Collaborator payload: " + t);
            return Optional.empty();
        }
    }

    @Override
    public List<OastInteraction> poll() {
        if (!isAvailable()) {
            return List.of();
        }
        List<OastInteraction> out = new ArrayList<>();
        try {
            Object interactions = client.getClass()
                    .getMethod("getAllInteractions").invoke(client);
            if (!(interactions instanceof List<?> list)) {
                return out;
            }
            for (Object interaction : list) {
                out.add(convert(interaction));
            }
        } catch (Throwable t) {
            log.debug("Collaborator poll failed: " + t);
        }
        return out;
    }

    private OastInteraction convert(Object interaction) throws Exception {
        String id = String.valueOf(interaction.getClass().getMethod("id").invoke(interaction));
        String typeName = String.valueOf(interaction.getClass().getMethod("type").invoke(interaction));
        String client_ = "";
        try {
            client_ = String.valueOf(interaction.getClass().getMethod("clientIp").invoke(interaction));
        } catch (Throwable ignored) {
            // Not every interaction carries a client address.
        }
        OastInteraction.Type type = switch (typeName.toUpperCase(java.util.Locale.ROOT)) {
            case "DNS" -> OastInteraction.Type.DNS;
            case "HTTP" -> OastInteraction.Type.HTTP;
            case "SMTP" -> OastInteraction.Type.SMTP;
            default -> OastInteraction.Type.OTHER;
        };
        String correlation = correlationByPayload.entrySet().stream()
                .filter(entry -> entry.getKey().contains(id) || id.contains(entry.getKey()))
                .map(Map.Entry::getValue)
                .findFirst()
                .orElse("");
        return new OastInteraction(id, correlation, type, client_, Instant.now(), typeName);
    }
}
