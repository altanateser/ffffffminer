package com.ffffff.miner.param.engine;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.param.fingerprint.ResponseFeatures;

import java.util.List;
import java.util.Optional;

/**
 * Sends one probe carrying a batch of guessed names and reports what came back.
 *
 * <p>This is the seam between the search algorithm and HTTP. {@link BucketSearch} is the
 * interesting, fragile part of the engine, and keeping it independent of Burp means it
 * can be exercised against a simulated target - including the awkward cases that matter
 * most, like a page with a rotating token, or a WAF that reacts to any unknown parameter.
 */
public interface ProbeSender {

    /**
     * @param features    fingerprint of the response
     * @param evidence    the exchange, when one is available; absent under simulation
     * @param elapsedMillis round-trip time, used for bucket sizing
     */
    record Probe(ResponseFeatures features, HttpRequestResponse evidence, long elapsedMillis) {
    }

    /**
     * Sends a request carrying {@code names}.
     *
     * @param names names to inject; empty means send the request untouched
     * @return the probe, or empty if the request failed
     */
    Optional<Probe> send(List<String> names);
}
