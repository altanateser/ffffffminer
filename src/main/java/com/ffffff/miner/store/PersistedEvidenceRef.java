package com.ffffff.miner.store;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.core.EvidenceRef;

import java.util.Optional;

/**
 * Evidence for a finding reloaded from disk.
 *
 * <p>There is no Burp object any more, so {@link #live()} is empty and actions that need
 * one (send to Repeater) are unavailable. The raw bytes are still there, so the findings
 * table renders identically to a live finding - which matters on Community, where a
 * restart is the only way findings ever come back.
 *
 * <p>Bytes are read lazily and cached: loading a store of several thousand findings must
 * not pull every message body into memory up front.
 */
public final class PersistedEvidenceRef implements EvidenceRef {

    private final MessageStore messages;
    private final String findingId;
    private final String url;
    private final String host;
    private final int port;
    private final boolean secure;

    private volatile boolean loaded;
    private volatile MessageStore.Pair pair;

    public PersistedEvidenceRef(MessageStore messages, String findingId,
                                String url, String host, int port, boolean secure) {
        this.messages = messages;
        this.findingId = findingId;
        this.url = url;
        this.host = host;
        this.port = port;
        this.secure = secure;
    }

    @Override
    public Optional<HttpRequestResponse> live() {
        return Optional.empty();
    }

    @Override
    public Optional<byte[]> requestBytes() {
        MessageStore.Pair p = load();
        return (p == null || p.request().length == 0) ? Optional.empty() : Optional.of(p.request());
    }

    @Override
    public Optional<byte[]> responseBytes() {
        MessageStore.Pair p = load();
        return (p == null || p.response().length == 0) ? Optional.empty() : Optional.of(p.response());
    }

    private MessageStore.Pair load() {
        if (!loaded) {
            synchronized (this) {
                if (!loaded) {
                    pair = messages.read(findingId).orElse(null);
                    loaded = true;
                }
            }
        }
        return pair;
    }

    @Override
    public String url() {
        return url;
    }

    @Override
    public String host() {
        return host;
    }

    @Override
    public int port() {
        return port;
    }

    @Override
    public boolean secure() {
        return secure;
    }
}
