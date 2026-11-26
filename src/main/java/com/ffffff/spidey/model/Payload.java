package com.ffffff.spidey.model;

/**
 * One concrete value to try, as authored in a skill or generated for a specific endpoint.
 *
 * <p>{@code where} says where in the request it goes and {@code expect} what in the response
 * shows it worked. Both are optional: they are what turns a bare string into something a
 * tester can act on without already knowing the attack.
 *
 * <p>{@code destructive} is the flag the safety model reads. A destructive payload can be
 * copied and can be sent to Repeater, but the attack runner will never fire it without an
 * explicit per-item confirmation, and no automated mode will fire it at all.
 */
public record Payload(String name, String value, String note, boolean destructive,
                      String where, String expect) {

    /**
     * Name prefix for payloads a local model generated.
     *
     * <p>One constant, because two places depend on it agreeing: the analyzer that names them
     * and the sidecar that recognises them as the tester's to keep across a re-analysis.
     */
    public static final String MODEL_PREFIX = "AI: ";

    public Payload {
        name = name == null || name.isBlank() ? "payload" : name.trim();
        value = value == null ? "" : value;
        note = note == null ? "" : note.trim();
        where = where == null ? "" : where.trim();
        expect = expect == null ? "" : expect.trim();
    }

    /**
     * A payload with no placement or success hint - most skill payloads, where the planner
     * works out the placement and the skill family says what to look for.
     */
    public Payload(String name, String value, String note, boolean destructive) {
        this(name, value, note, destructive, "", "");
    }

    public static Payload of(String name, String value) {
        return new Payload(name, value, "", false);
    }
}
