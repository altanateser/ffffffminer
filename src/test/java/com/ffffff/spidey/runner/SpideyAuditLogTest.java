package com.ffffff.spidey.runner;

import com.ffffff.spidey.probe.ProbeRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SpideyAuditLogTest {

    private static ProbeRequest probe(String path) {
        return new ProbeRequest("p", "k", "GET", "https://shop.example.com", path,
                Map.of(), "", "because");
    }

    @Test
    @DisplayName("refusals are recorded alongside sends")
    void recordsRefusals() {
        SpideyAuditLog log = new SpideyAuditLog();
        log.sent(probe("/robots.txt"), 200, "probe");
        log.refused(probe("/account/delete"), "path contains 'delete'", "probe");
        log.failed(probe("/slow"), "timeout", "probe");

        // A log that only records successes cannot demonstrate that anything was withheld,
        // which is the entire point of showing it to a client.
        assertEquals(1, log.countOf(SpideyAuditLog.Outcome.SENT));
        assertEquals(1, log.countOf(SpideyAuditLog.Outcome.REFUSED));
        assertEquals(1, log.countOf(SpideyAuditLog.Outcome.FAILED));
        assertTrue(log.summary().contains("1 sent, 1 refused, 1 failed"), log.summary());
    }

    @Test
    @DisplayName("the export names every request and its reason")
    void exportIsComplete() {
        SpideyAuditLog log = new SpideyAuditLog();
        log.sent(probe("/robots.txt"), 200, "probe");
        log.refused(probe("/pay"), "path contains 'pay'", "probe");

        String text = log.toDelimitedText();
        assertTrue(text.startsWith("time\toutcome\tmethod\turl\tstatus\treason\tsource"));
        assertTrue(text.contains("https://shop.example.com/robots.txt"));
        assertTrue(text.contains("path contains 'pay'"));
    }

    @Test
    @DisplayName("a tab inside a reason cannot corrupt the exported columns")
    void exportEscapesDelimiter() {
        SpideyAuditLog log = new SpideyAuditLog();
        log.refused(probe("/x"), "bad\treason", "probe");

        for (String line : log.toDelimitedText().split("\n")) {
            assertEquals(7, line.split("\t", -1).length, "row has the wrong column count: " + line);
        }
    }

    @Test
    @DisplayName("the log is bounded, and says so when it drops entries")
    void boundedWithDisclosure() {
        SpideyAuditLog log = new SpideyAuditLog();
        for (int i = 0; i < SpideyAuditLog.MAX_ENTRIES + 50; i++) {
            log.sent(probe("/p" + i), 200, "probe");
        }

        assertEquals(SpideyAuditLog.MAX_ENTRIES, log.entries().size());
        assertEquals(50, log.dropped());
        assertTrue(log.toDelimitedText().contains("50 older entries dropped"),
                "silent truncation of an audit log is worse than no cap");
    }
}
