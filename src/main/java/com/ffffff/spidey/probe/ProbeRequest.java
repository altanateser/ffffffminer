package com.ffffff.spidey.probe;

import java.util.List;
import java.util.Map;

/**
 * One request a probe wants to send, fully described before anything is sent.
 *
 * <p>Described rather than sent so the whole plan can be shown to the tester, counted, scope
 * checked and policy checked while it is still just data. A probe that cannot be printed
 * before it is fired cannot be reviewed.
 *
 * @param reason  why this is being sent, shown in the audit log verbatim
 * @param payload the value an attack request inserted, empty for probes and baselines. Kept
 *                so the response can be checked for it coming back unencoded.
 */
public record ProbeRequest(
        String probeId,
        String endpointKey,
        String method,
        String origin,
        String path,
        Map<String, String> headers,
        String body,
        String reason,
        String payload) {

    public ProbeRequest(String probeId, String endpointKey, String method, String origin, String path,
                        Map<String, String> headers, String body, String reason) {
        this(probeId, endpointKey, method, origin, path, headers, body, reason, "");
    }

    /** The same request with different headers - used to add spidEy's marker. */
    public ProbeRequest withHeaders(Map<String, String> newHeaders) {
        return new ProbeRequest(probeId, endpointKey, method, origin, path, newHeaders, body, reason, payload);
    }

    public ProbeRequest {
        payload = payload == null ? "" : payload;
        // Insertion order kept: an attack request replays the observed one, and header order is
        // part of what the server saw.
        headers = headers == null ? Map.of()
                : java.util.Collections.unmodifiableMap(new java.util.LinkedHashMap<>(headers));
        body = body == null ? "" : body;
    }

    public String url() {
        return origin + path;
    }

    /** The line shown in a dry-run preview and in the audit log. */
    public String summary() {
        return method + " " + url();
    }

    /** Methods that cannot change server state. */
    public boolean isReadOnly() {
        return switch (method) {
            case "GET", "HEAD", "OPTIONS" -> true;
            default -> false;
        };
    }

    public static List<String> readOnlyMethods() {
        return List.of("GET", "HEAD", "OPTIONS");
    }
}
