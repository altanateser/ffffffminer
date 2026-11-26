package com.ffffff.miner.param.engine;

import com.ffffff.miner.param.fingerprint.ResponseFeatures;
import com.ffffff.miner.param.fingerprint.TestFeatures;

import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import java.util.Set;

/**
 * A simulated web application, so the search algorithm can be tested without a network.
 *
 * <p>Deliberately supports the awkward behaviours, not just the easy one: a page with a
 * rotating token, a WAF that reacts to any unknown parameter, a server that rejects
 * oversized requests, and intermittent failures. Those are the cases where a naive
 * implementation reports the whole wordlist, and they are exactly what the engine's
 * confirmation and decoy machinery exists to survive.
 *
 * <p>Builds {@link ResponseFeatures} directly rather than going through Burp, since
 * Montoya's factories are unavailable outside a running Burp.
 */
final class FakeTarget implements ProbeSender {

    private final Set<String> liveParameters = new LinkedHashSet<>();
    private final Random random;

    private boolean noisy;
    private boolean wafRejectsUnknown;
    private int maxNamesPerRequest = Integer.MAX_VALUE;
    private double failureRate;
    private int requests;

    FakeTarget(long seed) {
        this.random = new Random(seed);
    }

    FakeTarget withLiveParameters(String... names) {
        liveParameters.addAll(List.of(names));
        return this;
    }

    /** Adds a value that changes on every response, like a CSRF token. */
    FakeTarget noisy() {
        this.noisy = true;
        return this;
    }

    /** Reacts to <em>any</em> unrecognised parameter, not just real ones. */
    FakeTarget withWafRejectingUnknownParams() {
        this.wafRejectsUnknown = true;
        return this;
    }

    FakeTarget withRequestLimit(int maxNames) {
        this.maxNamesPerRequest = maxNames;
        return this;
    }

    FakeTarget withFailureRate(double rate) {
        this.failureRate = rate;
        return this;
    }

    int requestCount() {
        return requests;
    }

    @Override
    public Optional<Probe> send(List<String> names) {
        requests++;

        if (failureRate > 0 && random.nextDouble() < failureRate) {
            return Optional.empty();
        }
        if (names.size() > maxNamesPerRequest) {
            // Oversized: the server drops the connection rather than answering.
            return Optional.empty();
        }

        int hits = 0;
        for (String name : names) {
            if (liveParameters.contains(name)) {
                hits++;
            }
        }
        boolean reactsToUnknown = wafRejectsUnknown && !names.isEmpty();

        int[] values = new int[ResponseFeatures.slotCount()];
        values[ResponseFeatures.Feature.STATUS_CODE.ordinal()] = 200;
        values[ResponseFeatures.Feature.HEADER_COUNT.ordinal()] = 6;
        values[ResponseFeatures.Feature.HEADER_NAMES_HASH.ordinal()] = 12345;
        values[ResponseFeatures.Feature.FIRST_LINE_HASH.ordinal()] = 999;
        values[ResponseFeatures.Feature.NEWLINES.ordinal()] = 20;
        values[ResponseFeatures.Feature.SPACES.ordinal()] = 300;
        values[ResponseFeatures.Feature.TAGS.ordinal()] = 40;
        values[ResponseFeatures.Feature.EQUALS.ordinal()] = 10;
        values[ResponseFeatures.Feature.QUOTES.ordinal()] = 30;
        values[ResponseFeatures.Feature.SEMICOLONS.ordinal()] = 5;
        values[ResponseFeatures.Feature.WORD_COUNT.ordinal()] = 500;
        values[ResponseFeatures.Feature.BODY_LENGTH.ordinal()] = 5_000;

        if (reactsToUnknown) {
            // A WAF blocks before the application ever sees the request, so the block
            // page is identical whether the parameter was real or invented. Letting a
            // real parameter still tint the response would make this a much easier
            // target than the real thing.
            values[ResponseFeatures.Feature.STATUS_CODE.ordinal()] = 403;
            values[ResponseFeatures.Feature.BODY_LENGTH.ordinal()] = 120;
            values[ResponseFeatures.Feature.WORD_COUNT.ordinal()] = 12;
            values[ResponseFeatures.Feature.TAGS.ordinal()] = 4;
            values[ResponseFeatures.Feature.SPACES.ordinal()] = 8;
            values[ResponseFeatures.Feature.NEWLINES.ordinal()] = 2;
            values[ResponseFeatures.Feature.QUOTES.ordinal()] = 0;
            values[ResponseFeatures.Feature.SEMICOLONS.ordinal()] = 0;
        } else if (hits > 0) {
            // A live parameter changes the page in proportion to how many hit.
            values[ResponseFeatures.Feature.BODY_LENGTH.ordinal()] += 37 * hits;
            values[ResponseFeatures.Feature.WORD_COUNT.ordinal()] += 4 * hits;
        }
        // A rotating token moves length and quote count on every single response.
        if (noisy) {
            values[ResponseFeatures.Feature.BODY_LENGTH.ordinal()] += random.nextInt(64);
            values[ResponseFeatures.Feature.QUOTES.ordinal()] += random.nextInt(4);
        }

        return Optional.of(new Probe(TestFeatures.of(values), null, 5));
    }
}
