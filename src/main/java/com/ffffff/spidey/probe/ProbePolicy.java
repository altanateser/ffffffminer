package com.ffffff.spidey.probe;

import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * The rules that decide whether spidEy is allowed to send something.
 *
 * <p>Deliberately a pure function of the request and the mode, in a package that cannot import
 * Burp, so every one of these decisions is unit-testable without a proxy running. Safety logic
 * that can only be exercised by pointing the tool at something real is safety logic nobody
 * exercises.
 *
 * <p>The policy is a deny-list layered under an allow-list, and both layers matter. The
 * catalogue only ever proposes read-only probes, so in principle the deny-list is unreachable;
 * it exists because "in principle" is doing a lot of work in a tool that fires HTTP requests at
 * someone else's production system, and because a future skill author will eventually add a
 * probe without reading this file.
 */
public final class ProbePolicy {

    /**
     * Path fragments that make an endpoint untouchable, whatever the method.
     *
     * <p>Matched against the templated path. A GET to {@code /account/delete} is a GET right up
     * until the application treats it as an action, and plenty do.
     */
    private static final List<String> DESTRUCTIVE_WORDS = List.of(
            "delete", "remove", "destroy", "purge", "wipe", "erase", "drop",
            "cancel", "revoke", "deactivate", "disable", "suspend", "close",
            "pay", "payment", "charge", "checkout", "transfer", "withdraw", "refund",
            "order", "purchase", "subscribe", "unsubscribe",
            "logout", "signout", "sign-out", "reset", "revert", "restore",
            "send", "email", "sms", "notify", "invite", "publish", "deploy");

    /** Verdict plus the reason, because a refusal the user cannot understand looks like a bug. */
    public record Decision(boolean allowed, String reason) {

        public static Decision allow() {
            return new Decision(true, "");
        }

        public static Decision deny(String reason) {
            return new Decision(false, reason);
        }
    }

    private ProbePolicy() {
    }

    /**
     * Whether a probe may be sent.
     *
     * @param inScope whether Burp's own target scope includes the URL. Checked by the caller
     *                because only the Burp adapter can answer it
     */
    public static Decision check(ProbeRequest request, Mode mode, boolean inScope) {
        if (!mode.allowsProbes()) {
            return Decision.deny("mode is " + mode.displayName());
        }
        if (!inScope) {
            // Not negotiable and not configurable. Sending to a host the tester has not put in
            // scope is the one mistake that turns a tool into an incident.
            return Decision.deny("out of Burp's target scope");
        }
        // GraphQL introspection is the single exception to read-only, and it is
        // exception-shaped on purpose: a POST whose body is one of two literal, hard-coded
        // schema queries. It reads and changes nothing, and every other POST is refused.
        boolean introspection = isIntrospection(request);
        if (!request.isReadOnly() && !introspection) {
            return Decision.deny("method " + request.method() + " is not read-only");
        }
        if (!introspection && carriesPayload(request)) {
            return Decision.deny("request carries a payload in a parameter");
        }
        String destructive = destructiveWordIn(request.path());
        if (destructive != null) {
            return Decision.deny("path contains '" + destructive + "'");
        }
        return Decision.allow();
    }

    /**
     * Whether an attack request may be sent.
     *
     * <p>Attack requests are allowed to carry payloads and to use unsafe methods - that is what
     * they are - so only the immovable guards apply: the mode, and the scope.
     */
    public static Decision checkAttack(ProbeRequest request, Mode mode, boolean inScope) {
        if (!mode.allowsAttacks()) {
            return Decision.deny("mode is " + mode.displayName() + ", not " + Mode.ATTACK.displayName());
        }
        if (!inScope) {
            return Decision.deny("out of Burp's target scope");
        }
        return Decision.allow();
    }

    /** The destructive word found in a path, or null. */
    public static String destructiveWordIn(String path) {
        String lower = path.toLowerCase(Locale.ROOT);
        for (String word : DESTRUCTIVE_WORDS) {
            if (containsAsSegmentOrWord(lower, word)) {
                return word;
            }
        }
        return null;
    }

    /**
     * Matches a whole word or path segment, not a substring.
     *
     * <p>Substring matching would refuse {@code /api/orders} for containing "order" while
     * missing {@code /account/Delete}. Bounding on non-alphanumeric characters catches
     * {@code /delete-user}, {@code /user_delete} and {@code /Delete} while leaving
     * {@code /undeleted} alone.
     */
    private static boolean containsAsSegmentOrWord(String haystack, String word) {
        int from = 0;
        while (true) {
            int at = haystack.indexOf(word, from);
            if (at < 0) {
                return false;
            }
            boolean startBounded = at == 0 || !isWordChar(haystack.charAt(at - 1));
            int end = at + word.length();
            boolean endBounded = end >= haystack.length() || !isWordChar(haystack.charAt(end));
            if (startBounded && endBounded) {
                return true;
            }
            from = at + 1;
        }
    }

    private static boolean isWordChar(char c) {
        return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
    }

    /** True only for a body that is literally one of the permitted introspection queries. */
    private static boolean isIntrospection(ProbeRequest request) {
        return GRAPHQL_INTROSPECTION_BODIES.contains(request.body().strip());
    }

    /**
     * Whether a request puts a value into a parameter.
     *
     * <p>A safe-active probe asks a question about the server; it never supplies input. A probe
     * with a query string or a body is no longer a probe, it is a test.
     */
    private static boolean carriesPayload(ProbeRequest request) {
        return !request.body().isBlank() || request.path().indexOf('?') >= 0;
    }

    /** The exact bodies allowed through the no-payload rule. Compared literally. */
    public static final Set<String> GRAPHQL_INTROSPECTION_BODIES = Set.of(
            "{\"query\":\"{__typename}\"}",
            "{\"query\":\"{__schema{types{name}}}\"}");
}
