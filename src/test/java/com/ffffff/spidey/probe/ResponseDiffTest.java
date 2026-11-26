package com.ffffff.spidey.probe;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ResponseDiffTest {

    @Test
    @DisplayName("an identical response is not interesting")
    void identicalIsBoring() {
        var verdict = ResponseDiff.compare(200, 1000, "hello", 200, 1000, "hello", 50, 52);
        assertFalse(verdict.interesting());
    }

    @Test
    @DisplayName("a status change is flagged")
    void statusChange() {
        var verdict = ResponseDiff.compare(200, 1000, "ok", 500, 1000, "ok", 50, 50);
        assertTrue(verdict.interesting());
        assertTrue(verdict.summary().contains("200 → 500"));
    }

    @Test
    @DisplayName("small length jitter is tolerated, a real change is not")
    void lengthTolerance() {
        assertFalse(ResponseDiff.compare(200, 1000, "a", 200, 1020, "a", 50, 50).interesting(),
                "2% jitter is a timestamp, not a finding");
        assertTrue(ResponseDiff.compare(200, 1000, "a", 200, 4000, "a", 50, 50).interesting());
    }

    @Test
    @DisplayName("a new error marker is flagged, an existing one is not")
    void markersMustBeNew() {
        assertTrue(ResponseDiff.compare(200, 100, "fine", 200, 100,
                "You have an error in your SQL syntax", 50, 50).interesting());

        // A site that always says this is not telling us anything by saying it again.
        assertFalse(ResponseDiff.compare(403, 100, "Access denied", 403, 100,
                "Access denied", 50, 50).interesting());
    }

    @Test
    @DisplayName("a file read is flagged by its contents")
    void fileReadMarker() {
        var verdict = ResponseDiff.compare(200, 100, "image", 200, 900,
                "root:x:0:0:root:/root:/bin/bash", 50, 50);
        assertTrue(verdict.interesting());
        assertTrue(verdict.summary().contains("root:x:0:0"));
    }

    @Test
    @DisplayName("a large timing swing is flagged, because blind injection gives nothing else")
    void timingSwing() {
        assertTrue(ResponseDiff.compare(200, 100, "a", 200, 100, "a", 100, 6000).interesting());
        assertFalse(ResponseDiff.compare(200, 100, "a", 200, 100, "a", 100, 250).interesting(),
                "ordinary variance must not be reported as a finding");
    }
}
