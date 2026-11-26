package com.ffffff.miner.core;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;

/** One request/response a scan should work on. */
public record ScanTarget(HttpRequestResponse message, String url, String host, int port, boolean secure) {

    public static ScanTarget of(HttpRequestResponse message) {
        String url = "";
        String host = "";
        int port = 0;
        boolean secure = false;
        try {
            if (message.request() != null) {
                url = message.request().url();
            }
            HttpService service = message.httpService();
            if (service != null) {
                host = service.host();
                port = service.port();
                secure = service.secure();
            }
        } catch (RuntimeException e) {
            // A malformed request should not prevent the rest of a batch from scanning.
        }
        return new ScanTarget(message, url, host, port, secure);
    }

    public boolean hasResponse() {
        try {
            return message.response() != null;
        } catch (RuntimeException e) {
            return false;
        }
    }

    public String authority() {
        return Urls.authority(host, port, secure);
    }

    public String path() {
        return Urls.path(url);
    }
}
