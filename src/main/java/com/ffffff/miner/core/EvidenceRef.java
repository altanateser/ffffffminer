package com.ffffff.miner.core;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.Optional;

/**
 * Indirection over the request/response a finding came from.
 *
 * <p>A {@link Finding} cannot hold a raw {@link HttpRequestResponse}: those are
 * Burp-owned objects that do not survive an extension reload, cannot be reconstructed
 * after a Burp restart, and cannot be serialised by us. But the findings table has to
 * show the message either way, and on Community - where there are no project files -
 * reloaded findings are the normal case rather than the exception.
 *
 * <p>So there are two implementations: a live one that wraps the Burp object while it is
 * still in memory, and a persisted one backed by bytes read from our own store. The UI
 * calls {@link #requestBytes()} / {@link #responseBytes()} and does not care which.
 */
public interface EvidenceRef {

    /** The Burp object, if this finding is from the current session. */
    Optional<HttpRequestResponse> live();

    Optional<byte[]> requestBytes();

    Optional<byte[]> responseBytes();

    /** Full URL the finding relates to. */
    String url();

    String host();

    int port();

    boolean secure();

    /** An {@code EvidenceRef} with no message attached - for findings not tied to one. */
    static EvidenceRef none(String url, String host, int port, boolean secure) {
        return new EvidenceRef() {
            @Override
            public Optional<HttpRequestResponse> live() {
                return Optional.empty();
            }

            @Override
            public Optional<byte[]> requestBytes() {
                return Optional.empty();
            }

            @Override
            public Optional<byte[]> responseBytes() {
                return Optional.empty();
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
        };
    }
}
