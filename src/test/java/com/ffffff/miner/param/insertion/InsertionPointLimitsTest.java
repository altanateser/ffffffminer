package com.ffffff.miner.param.insertion;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Guards the wire-size limits.
 *
 * <p>These exist because of a real failure observed against a live target: batches large
 * enough to exceed a server's URL limit came back looking identical to the baseline, so
 * every name in them was eliminated without having been sent. The scan finished fast,
 * reported "0 found", and looked entirely healthy.
 */
class InsertionPointLimitsTest {

    private static List<String> names(int count) {
        List<String> names = new ArrayList<>(count);
        for (int i = 0; i < count; i++) {
            names.add("param" + i);
        }
        return names;
    }

    @Test
    @DisplayName("URL-bearing insertion points stay under the common 8KB server limit")
    void urlLimitsAreBelowServerLimits() {
        // nginx, Apache and Cloudflare all enforce around 8 KB.
        for (ParamType type : List.of(ParamType.QUERY, ParamType.COOKIE, ParamType.HEADER)) {
            int limit = InsertionPoint.forType(type).maxRequestBytes();
            assertTrue(limit <= 8_000,
                    type + " allows " + limit + " bytes, above the common 8KB server limit");
            assertTrue(limit >= 2_000, type + " limit of " + limit + " is impractically small");
        }
    }

    @Test
    @DisplayName("body insertion points allow far more, since bodies are not URL-limited")
    void bodyLimitsAreLarger() {
        for (ParamType type : List.of(ParamType.BODY_FORM, ParamType.BODY_JSON)) {
            assertTrue(InsertionPoint.forType(type).maxRequestBytes() > 100_000,
                    type + " should permit a large body");
        }
    }

    @Test
    @DisplayName("the byte limit binds long before the name-count limit for query params")
    void byteLimitBindsFirst() {
        // This is the whole point: capacity() says 65,536 names are permissible, but
        // 65,536 query parameters is over a megabyte of URL. Counting names alone would
        // never catch that.
        InsertionPoint query = InsertionPoint.forType(ParamType.QUERY);
        String pairs = InsertionPoint.buildPairs(names(query.capacity()), "canary", "&");

        assertTrue(pairs.length() > query.maxRequestBytes() * 10,
                "expected the name-count capacity to blow far past the byte limit");
    }

    @Test
    @DisplayName("a realistic batch size fits within the byte limit")
    void seedBatchFits() {
        // The seed size must not be rejected on the first probe, or the sizer spends its
        // whole budget shrinking before it tests anything.
        for (ParamType type : ParamType.values()) {
            InsertionPoint point = InsertionPoint.forType(type);
            String pairs = InsertionPoint.buildPairs(names(type.seedBucketSize()), "canary", "&");
            assertTrue(pairs.length() < point.maxRequestBytes(),
                    type + " seed batch of " + type.seedBucketSize() + " is "
                            + pairs.length() + " bytes, over its " + point.maxRequestBytes()
                            + "-byte limit");
        }
    }

    @Test
    @DisplayName("roughly how many query parameters actually fit")
    void practicalQueryBatchSize() {
        InsertionPoint query = InsertionPoint.forType(ParamType.QUERY);
        int fitting = 0;
        for (int size = 16; size <= 4096; size *= 2) {
            if (InsertionPoint.buildPairs(names(size), "canary", "&").length()
                    < query.maxRequestBytes()) {
                fitting = size;
            }
        }
        // Around 256 rather than the 4,096 the engine used to attempt. Still a 256x
        // reduction in requests versus testing names one at a time.
        assertTrue(fitting >= 128 && fitting <= 512,
                "expected a few hundred query params to fit, got " + fitting);
    }

    @Test
    @DisplayName("every insertion point declares both limits")
    void allTypesDeclareLimits() {
        for (ParamType type : ParamType.values()) {
            InsertionPoint point = InsertionPoint.forType(type);
            assertEquals(type, point.type());
            assertTrue(point.capacity() > 0, type + " has no capacity");
            assertTrue(point.maxRequestBytes() > 0, type + " has no byte limit");
        }
    }
}
