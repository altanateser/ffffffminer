package com.ffffff.miner.store;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.core.EvidenceRef;

import java.util.Optional;

/**
 * Evidence backed by a Burp object still held in memory.
 *
 * <p>Valid only for the current session: {@link HttpRequestResponse} does not survive an
 * extension reload. The store writes the bytes out separately so the finding degrades to
 * a {@link PersistedEvidenceRef} rather than losing its message entirely.
 */
public final class LiveEvidenceRef implements EvidenceRef {

    private final HttpRequestResponse message;
    private final String url;
    private final String host;
    private final int port;
    private final boolean secure;

    public LiveEvidenceRef(HttpRequestResponse message) {
        this.message = message;

        String resolvedUrl = "";
        String resolvedHost = "";
        int resolvedPort = 0;
        boolean resolvedSecure = false;
        try {
            if (message.request() != null) {
                resolvedUrl = message.request().url();
            }
            HttpService service = message.httpService();
            if (service != null) {
                resolvedHost = service.host();
                resolvedPort = service.port();
                resolvedSecure = service.secure();
            }
        } catch (RuntimeException e) {
            // A malformed request can throw on url(); a finding without a URL still
            // beats an exception escaping into a scan.
        }
        this.url = resolvedUrl;
        this.host = resolvedHost;
        this.port = resolvedPort;
        this.secure = resolvedSecure;
    }

    @Override
    public Optional<HttpRequestResponse> live() {
        return Optional.of(message);
    }

    @Override
    public Optional<byte[]> requestBytes() {
        try {
            return (message.request() == null)
                    ? Optional.empty()
                    : Optional.of(message.request().toByteArray().getBytes());
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    @Override
    public Optional<byte[]> responseBytes() {
        try {
            return (message.response() == null)
                    ? Optional.empty()
                    : Optional.of(message.response().toByteArray().getBytes());
        } catch (RuntimeException e) {
            return Optional.empty();
        }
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
