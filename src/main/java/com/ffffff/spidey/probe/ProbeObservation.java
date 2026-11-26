package com.ffffff.spidey.probe;

import java.util.Locale;
import java.util.Map;

/**
 * What one safe probe got back: enough to judge it, nothing more.
 *
 * @param headers   only the headers a probe actually asks about (CORS, Allow, banner)
 * @param bodyHead  the first part of the body, for shape checks
 */
public record ProbeObservation(ProbeRequest request, int status, String contentType, int length,
                               Map<String, String> headers, String bodyHead) {

    public ProbeObservation {
        contentType = contentType == null ? "" : contentType;
        headers = headers == null ? Map.of() : Map.copyOf(headers);
        bodyHead = bodyHead == null ? "" : bodyHead;
    }

    /** Case-insensitive header lookup; empty string when absent. */
    public String header(String name) {
        for (Map.Entry<String, String> e : headers.entrySet()) {
            if (e.getKey().equalsIgnoreCase(name)) {
                return e.getValue();
            }
        }
        return "";
    }

    public boolean isHtml() {
        return contentType.toLowerCase(Locale.ROOT).contains("html");
    }

    public boolean ok() {
        return status >= 200 && status < 300;
    }
}
