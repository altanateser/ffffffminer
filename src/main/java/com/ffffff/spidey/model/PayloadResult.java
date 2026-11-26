package com.ffffff.spidey.model;

import java.time.Instant;
import java.util.List;

/**
 * What happened to one payload of one checklist item: what the last run saw, and what the
 * tester decided.
 *
 * <p>The two are kept apart on purpose. A run can only say a response differed from the
 * baseline - which is where both real findings and false positives start - and the tester's
 * judgement must survive the next run rather than be overwritten by it.
 *
 * @param name       the payload's name; with the value, it identifies the payload in its item
 * @param value      the payload's value
 * @param run        what the last run saw, or null if it was never sent
 * @param positions  one line per place it was tried: where, status, length, and the diff
 * @param runAt      when the last run finished
 * @param verdict    the tester's call, or null if they have not made one
 * @param verdictAt  when they made it
 */
public record PayloadResult(String name, String value, Run run, List<String> positions, Instant runAt,
                            Verdict verdict, Instant verdictAt) {

    /** What a run can tell on its own. */
    public enum Run {
        /** At least one position answered differently from the baseline: look at it. */
        DIFFERED("differed"),
        /** Every position answered like the baseline. */
        NO_EFFECT("no effect"),
        /** It was planned but nothing came back: refused, or the request failed. */
        FAILED("not sent");

        private final String label;

        Run(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }
    }

    /** What only the tester can decide. */
    public enum Verdict {
        /** The tester saw it work. Shown as "confirmed"; stored as WORKS so saved marks still load. */
        WORKS("confirmed"),
        DOES_NOT_WORK("doesn't work"),
        FALSE_POSITIVE("false positive");

        private final String label;

        Verdict(String label) {
            this.label = label;
        }

        public String label() {
            return label;
        }

        public static Verdict parse(String text) {
            for (Verdict v : values()) {
                if (v.name().equalsIgnoreCase(text)) {
                    return v;
                }
            }
            return null;
        }
    }

    public PayloadResult {
        name = name == null ? "" : name;
        value = value == null ? "" : value;
        positions = positions == null ? List.of() : List.copyOf(positions);
    }

    /** The label shown on the payload: the tester's call if made, else the run's. */
    public String label() {
        return verdict != null ? verdict.label() : run != null ? run.label() : "";
    }

    public PayloadResult withRun(Run newRun, List<String> newPositions, Instant at) {
        return new PayloadResult(name, value, newRun, newPositions, at, verdict, verdictAt);
    }

    public PayloadResult withVerdict(Verdict newVerdict, Instant at) {
        return new PayloadResult(name, value, run, positions, runAt, newVerdict, newVerdict == null ? null : at);
    }

    /**
     * How a payload is told apart from its neighbours: name and value together.
     *
     * <p>Value alone was not enough - a skill can try the same quote in two parameters as two
     * payloads, and their results must not merge into one.
     */
    public static String keyOf(com.ffffff.spidey.model.Payload payload) {
        return keyOf(payload.name(), payload.value());
    }

    public static String keyOf(String name, String value) {
        return name + "\u0000" + value;
    }

    public String key() {
        return keyOf(name, value);
    }

    /** This payload's result, falling back to one saved before results carried names. */
    public static PayloadResult lookup(java.util.Map<String, PayloadResult> results,
                                       com.ffffff.spidey.model.Payload payload) {
        PayloadResult exact = results.get(keyOf(payload));
        if (exact != null) {
            return exact;
        }
        for (PayloadResult r : results.values()) {
            if (r.name().isEmpty() && r.value().equals(payload.value())) {
                return r;
            }
        }
        return null;
    }

    public static Run parseRun(String text) {
        for (Run r : Run.values()) {
            if (r.name().equalsIgnoreCase(text)) {
                return r;
            }
        }
        return null;
    }
}
