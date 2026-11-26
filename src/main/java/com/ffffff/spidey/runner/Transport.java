package com.ffffff.spidey.runner;

import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.probe.ProbeRequest;

import java.util.Map;

/**
 * Puts one planned request on the wire.
 *
 * <p>The seam between deciding what to send and sending it. In Burp this is
 * {@link BurpTransport}, which goes through the project's shared, rate-limited HTTP chokepoint.
 * In tests it is a plain socket client against a local server - which is what makes it possible
 * to verify, end to end and over real TCP, that an attack request carries the session it is
 * supposed to carry. Before this existed that path could only be checked by pointing the tool at
 * a live target, and it shipped with a bug that dropped the session from every request.
 */
public interface Transport {

    /** What came back. {@code body} is the head of the body, decoded ISO-8859-1. */
    record Response(int status, int length, String body, Map<String, String> headers, long millis) {

        public Response {
            body = body == null ? "" : body;
            headers = headers == null ? Map.of() : Map.copyOf(headers);
        }
    }

    /**
     * Sends a request.
     *
     * @return the response, or null when nothing came back
     * @throws Cancellation.CancelledException when the kill switch fires mid-request
     */
    Response send(ProbeRequest request, Cancellation cancellation);
}
