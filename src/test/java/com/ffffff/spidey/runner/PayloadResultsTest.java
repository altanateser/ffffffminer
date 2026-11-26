package com.ffffff.spidey.runner;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.PayloadResult;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.probe.ResponseDiff;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** One run, folded into a result per payload. */
class PayloadResultsTest {

    private static ChecklistItem item(List<Payload> payloads) {
        return new ChecklistItem("i1", "s1", "k1", "file-upload", "ext", "Extension bypass", "r", 4, 0.5, 1, 4.0,
                ItemStatus.TODO, Origin.SKILL_RULE, payloads, List.of(), List.of(), "", Instant.EPOCH);
    }

    private static final HttpExchange OBSERVED = Fixtures.get("/files/7?name=report.pdf&kind=doc").build();
    private static final EndpointTemplate ENDPOINT = TemplateBuilder.build(List.of(OBSERVED)).get(0);

    private static Map<Payload, List<ProbeRequest>> plannedByValue(ChecklistItem item, AttackPlanner.Plan full) {
        Map<Payload, List<ProbeRequest>> out = new LinkedHashMap<>();
        for (Payload p : item.payloads()) {
            out.put(p, AttackPlanner.plan(item(List.of(p)), ENDPOINT, OBSERVED).requests().stream()
                    .filter(full.requests()::contains).toList());
        }
        return out;
    }

    private static List<ProbeRequest> of(Map<Payload, List<ProbeRequest>> planned, String value) {
        return planned.entrySet().stream().filter(e -> e.getKey().value().equals(value)).findFirst().orElseThrow().getValue();
    }

    private static PayloadResult result(Map<String, PayloadResult> results, ChecklistItem item, String value) {
        Payload p = item.payloads().stream().filter(x -> x.value().equals(value)).findFirst().orElseThrow();
        return PayloadResult.lookup(results, p);
    }

    @Test
    @DisplayName("planning a payload alone yields exactly its share of the full plan's requests")
    void perPayloadPlansPartitionTheRun() {
        ChecklistItem item = item(List.of(Payload.of("php", "shell.php"), Payload.of("jsp", "a.jsp")));
        AttackPlanner.Plan full = AttackPlanner.plan(item, ENDPOINT, OBSERVED);
        Map<Payload, List<ProbeRequest>> byValue = plannedByValue(item, full);

        List<ProbeRequest> union = new ArrayList<>();
        byValue.values().forEach(union::addAll);
        assertEquals(full.size(), union.size(), "every request belongs to one payload");
        assertEquals(new HashSet<>(full.requests()), new HashSet<>(union));
        Set<ProbeRequest> php = new HashSet<>(of(byValue, "shell.php"));
        assertTrue(of(byValue, "a.jsp").stream().noneMatch(php::contains), "and to only one");
    }

    @Test
    @DisplayName("a payload that differed anywhere is 'differed', one that never did is 'no effect', and the tester's call survives a rerun")
    void runResultsPerPayload() {
        ChecklistItem item = item(List.of(Payload.of("php", "shell.php"), Payload.of("jsp", "a.jsp"),
                Payload.of("asp", "x.asp")));
        AttackPlanner.Plan full = AttackPlanner.plan(item, ENDPOINT, OBSERVED);
        Map<Payload, List<ProbeRequest>> byValue = plannedByValue(item, full);

        List<AttackRunner.Row> rows = new ArrayList<>();
        for (ProbeRequest r : of(byValue, "shell.php")) {
            boolean echoed = r.path().contains("name=shell.php");
            rows.add(new AttackRunner.Row(r, 201, echoed ? 64 : 51, 5,
                    new ResponseDiff.Verdict(echoed, echoed ? "payload reflected unencoded" : "no difference", List.of())));
        }
        for (ProbeRequest r : of(byValue, "a.jsp")) {
            rows.add(new AttackRunner.Row(r, 201, 51, 5, new ResponseDiff.Verdict(false, "no difference", List.of())));
        }
        // x.asp: planned, but nothing came back.
        AttackRunner.Result run = new AttackRunner.Result(rows, rows.size(), 0, of(byValue, "x.asp").size(), "");

        Map<String, PayloadResult> first = PayloadResults.merge(byValue, run, Map.of(), Instant.EPOCH);
        assertEquals(PayloadResult.Run.DIFFERED, result(first, item, "shell.php").run());
        assertEquals(PayloadResult.Run.NO_EFFECT, result(first, item, "a.jsp").run());
        assertEquals(PayloadResult.Run.FAILED, result(first, item, "x.asp").run());
        assertTrue(result(first, item, "shell.php").positions().stream()
                .anyMatch(l -> l.startsWith("differs  query parameter name") && l.contains("reflected")),
                result(first, item, "shell.php").positions().toString());

        Map<String, PayloadResult> judged = new LinkedHashMap<>(first);
        PayloadResult php = result(first, item, "shell.php");
        judged.put(php.key(), php.withVerdict(PayloadResult.Verdict.FALSE_POSITIVE, Instant.EPOCH));
        Map<String, PayloadResult> rerun = PayloadResults.merge(byValue, run, judged, Instant.EPOCH.plusSeconds(60));
        assertEquals(PayloadResult.Verdict.FALSE_POSITIVE, result(rerun, item, "shell.php").verdict(), "a rerun keeps the call");
        assertEquals("false positive", result(rerun, item, "shell.php").label());
        assertEquals(Instant.EPOCH.plusSeconds(60), result(rerun, item, "shell.php").runAt(), "but refreshes what was seen");
    }

    @Test
    @DisplayName("two payloads with the same value keep separate results")
    void sameValueDifferentPayloads() {
        Payload inName = new Payload("quote in name", "'", "", false, "query parameter name", "");
        Payload inKind = new Payload("quote in kind", "'", "", false, "query parameter kind", "");
        ChecklistItem item = item(List.of(inName, inKind));
        AttackPlanner.Plan full = AttackPlanner.plan(item, ENDPOINT, OBSERVED);
        Map<Payload, List<ProbeRequest>> byPayload = plannedByValue(item, full);
        assertEquals(1, byPayload.get(inName).size());
        assertEquals(1, byPayload.get(inKind).size());

        List<AttackRunner.Row> rows = List.of(
                new AttackRunner.Row(byPayload.get(inName).get(0), 500, 90, 5,
                        new ResponseDiff.Verdict(true, "status 200 → 500", List.of())),
                new AttackRunner.Row(byPayload.get(inKind).get(0), 200, 51, 5,
                        new ResponseDiff.Verdict(false, "no difference", List.of())));
        Map<String, PayloadResult> results = PayloadResults.merge(byPayload,
                new AttackRunner.Result(rows, 2, 0, 0, ""), Map.of(), Instant.EPOCH);

        assertEquals(PayloadResult.Run.DIFFERED, PayloadResult.lookup(results, inName).run());
        assertEquals(PayloadResult.Run.NO_EFFECT, PayloadResult.lookup(results, inKind).run());

        // A result saved before results carried names still finds its payload by value.
        PayloadResult legacy = new PayloadResult("", "shell.php", PayloadResult.Run.DIFFERED, List.of(), Instant.EPOCH,
                PayloadResult.Verdict.WORKS, Instant.EPOCH);
        assertEquals(legacy, PayloadResult.lookup(Map.of(legacy.key(), legacy), Payload.of("php", "shell.php")));
    }
}
