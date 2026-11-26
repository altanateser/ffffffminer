package com.ffffff.spidey.probe;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.Payload;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Turns a payload into instructions a tester can follow.
 *
 * <p>A bare value - {@code id+1}, {@code "role": "admin"}, {@code %7Bme%7Bid%7D%7D} - only helps
 * someone who already knows the attack. This answers the rest from what spidEy already knows:
 * where the planner would put it, what the request looks like before and after, why it is
 * worth trying, and what in the response would mean it worked.
 */
public final class PayloadGuide {

    /** Where the planner's request reason separates the payload name from its position. */
    private static final String INTO = " into ";
    private static final int PREVIEW_BODY_LIMIT = 600;

    /**
     * What a successful attempt looks like, per skill family.
     *
     * <p>Used when the payload carries no {@code expect} of its own. Written as response
     * signals, because "compare with the baseline" is only useful once you know what to
     * compare.
     */
    private static final Map<String, String> SIGNALS = Map.ofEntries(
            Map.entry("idor-bola", "A 2xx carrying another user's object where you expected 401, 403 or 404."
                    + " Compare owner fields (id, email, name) with your own account's."),
            Map.entry("mass-assignment", "The request is accepted with the extra field, and it sticks: fetch the"
                    + " object again and check whether the field (role, price, owner...) changed."),
            Map.entry("business-logic", "The server takes the value at face value: the total, price, quantity or"
                    + " state in the response, or in the next step of the flow, reflects what you sent."),
            Map.entry("graphql", "Data instead of an error: schema types and fields, or objects and fields your"
                    + " user should not be able to read."),
            Map.entry("cors", "Access-Control-Allow-Origin repeats the Origin you sent (or null) together with"
                    + " Access-Control-Allow-Credentials: true."),
            Map.entry("csrf", "The state change still succeeds without the token, with an empty or wrong token, or"
                    + " with another site's Origin or Referer."),
            Map.entry("jwt", "The altered token is still accepted: the same 2xx and user as before, or a different"
                    + " user, instead of 401."),
            Map.entry("path-traversal", "Contents of a file other than the one asked for (lines of /etc/passwd,"
                    + " win.ini), or an error that reveals the resolved path."),
            Map.entry("ssrf", "The server fetches the URL you gave it: a hit on your listener or Collaborator,"
                    + " internal content in the response, or a clear change in timing or size."),
            Map.entry("file-upload", "The file is accepted and stored. Fetch it back and check the Content-Type and"
                    + " path it is served with, and whether it renders or executes."),
            Map.entry("rest-api", "A different status, extra fields, or a method or version that answers 2xx where"
                    + " it should not."),
            Map.entry("exposed-files", "Real file content, not the site's normal 404 or index page."),
            Map.entry("csp-weakness", "Your script runs despite the policy. Check the Content-Security-Policy"
                    + " header on the response that rendered it."),
            Map.entry("missing-hsts", "No Strict-Transport-Security header, and the site answers or redirects"
                    + " over plain http://."),
            Map.entry("missing-nosniff", "No X-Content-Type-Options: nosniff on the response."),
            Map.entry("server-banner", "A version string you can match against published advisories."),
            Map.entry("session-cookies", "The session cookie is set without the attribute: sent over http://"
                    + " without Secure, readable through document.cookie without HttpOnly, sent cross-site"
                    + " without SameSite."),
            Map.entry("clickjacking", "The logged-in page renders inside a frame on another origin."),
            Map.entry("verbose-errors", "File paths, class or module names, versions, or a query fragment in"
                    + " the error."),
            Map.entry("open-redirect", "A 3xx whose Location is the off-site address you supplied."),
            Map.entry("auth-flows", "The control is missing: no slowdown after repeated failures, a different"
                    + " answer for unknown accounts, or a token or session that keeps working."),
            Map.entry("oauth-oidc", "The authorization server accepts the changed value and the flow"
                    + " completes - a code or token goes where you pointed it."),
            Map.entry("host-header", "The forged host appears in a Location header, a link in the page, or an"
                    + " emailed link."));

    private static final String BASELINE = "Compare with the original response: status code, length, and"
            + " anything in the body that should not be there.";

    /** Everything the panel shows about one payload. Empty strings mean "nothing to say". */
    public record Explanation(String value, String decoded, String where, String sentAs, String before,
                              String after, int otherPlaces, String why, String expect, List<String> steps,
                              ProbeRequest request) {

        public Explanation {
            steps = steps == null ? List.of() : List.copyOf(steps);
        }

        /** A request that can be opened in Repeater with the payload in place, if planned. */
        public boolean hasRequest() {
            return request != null;
        }
    }

    private PayloadGuide() {
    }

    public static Explanation explain(ChecklistItem item, Payload payload, AttackPlanner.Plan plan) {
        String value = payload.value();
        String decoded = decodedForm(value);
        boolean instruction = AttackPlanner.isInstruction(value);
        List<ProbeRequest> requests = plan == null ? List.of() : plan.requests();
        ProbeRequest first = requests.isEmpty() ? null : requests.getFirst();

        String where = where(payload, instruction, requests, plan);

        String sentAs = "";
        if (first != null && !first.payload().isEmpty() && !first.payload().equals(value)) {
            sentAs = first.payload() + "  (worked out from the value in the observed request)";
        }

        String before = "";
        String after = "";
        if (first != null && plan.baseline() != null) {
            // Headers that differ are shown too: for a header payload they are the whole change.
            List<String> changed = new ArrayList<>();
            for (Map.Entry<String, String> h : first.headers().entrySet()) {
                if (!h.getValue().equals(headerValue(plan.baseline(), h.getKey()))) {
                    changed.add(h.getKey());
                }
            }
            before = requestText(plan.baseline(), changed);
            after = requestText(first, changed);
        }

        String why = payload.note().isBlank() ? item.rationale() : payload.note();
        int marker = why.indexOf("\n\n");
        if (payload.note().isBlank() && marker > 0) {
            why = why.substring(0, marker);
        }

        String expect = payload.expect().isBlank()
                ? SIGNALS.getOrDefault(item.skillId(), "") : payload.expect();
        expect = expect.isBlank() ? BASELINE : expect + "\n" + BASELINE;

        List<String> steps = new ArrayList<>();
        if (first != null) {
            steps.add("Click Open in Repeater: the observed request opens with this payload already in place.");
        } else if (instruction) {
            steps.add("Send the endpoint to Repeater, then " + lowerFirst(stripParens(value)) + ".");
        } else {
            steps.add("Send the endpoint to Repeater and put the value into "
                    + (payload.where().isBlank() ? "the part of the request you are testing" : payload.where())
                    + ".");
        }
        if (!decoded.isEmpty()) {
            steps.add("The value is already URL-encoded. Paste the decoded form, or it will be encoded twice.");
        }
        steps.add("Send it, and compare the response with the original request's.");
        if (payload.name().startsWith(Payload.MODEL_PREFIX)) {
            // Every model payload is flagged destructive as a precaution, not because this one is
            // known to be: saying "can change data" about a login attempt cried wolf.
            steps.add("Suggested by a model and not reviewed: read it before sending, and use a test account."
                    + " spidEy always asks before sending it.");
        } else if (payload.destructive()) {
            steps.add("This payload can change data on the server. Use a test account or an object you own.");
        }

        return new Explanation(value, decoded, where, sentAs, before, after,
                Math.max(0, requests.size() - 1), why, expect, steps, first);
    }

    private static String where(Payload payload, boolean instruction, List<ProbeRequest> requests,
                                AttackPlanner.Plan plan) {
        String stated = payload.where();
        if (instruction) {
            String step = "Not a value to paste - a manual step: " + lowerFirst(stripParens(payload.value())) + ".";
            return stated.isBlank() ? step : step + "\nWhere: " + stated + ".";
        }
        AttackPlanner.HeaderPayload header = AttackPlanner.HeaderPayload.parse(payload.value());
        if (header != null) {
            boolean upload = plan != null && plan.baseline() != null
                    && String.valueOf(headerValue(plan.baseline(), "Content-Type")).toLowerCase(java.util.Locale.ROOT)
                    .contains("multipart");
            if (upload && header.name().equalsIgnoreCase("content-type")) {
                return "The Content-Type of the uploaded file's part inside the multipart body - not the request"
                        + " header. Set it by hand in Repeater.";
            }
            String text = "Sets the " + header.name() + " request header to " + header.value()
                    + ". Everything else is sent as observed.";
            if (AttackPlanner.hasHumanPlaceholder(header.value())) {
                text += " Fill in the placeholder first.";
            }
            return text;
        }
        String placed = placement(requests);
        if (AttackPlanner.followsMatch(payload)) {
            return placed.isEmpty()
                    ? "Goes into the parameter that made this skill match. This request has none of them, so it is"
                    + " not sent automatically - paste it by hand into the input you are testing."
                    : "Goes into the parameter that made this skill match.\nWhen the item is run, spidEy tries it"
                    + " here: " + lowerFirst(placed);
        }
        if (!stated.isBlank()) {
            return placed.isEmpty() ? capitalise(stated) + "."
                    : capitalise(stated) + ".\nWhen the item is run, spidEy tries it here: " + lowerFirst(placed);
        }
        if (!placed.isEmpty()) {
            return placed;
        }
        if (plan != null && !plan.warning().isBlank()) {
            return plan.warning();
        }
        return "There is no parameter to put it in automatically. Paste it by hand into the part of the"
                + " request you are testing.";
    }

    /** Where the planner put the payload, from its requests' reasons; empty if nowhere. */
    private static String placement(List<ProbeRequest> requests) {
        if (requests.isEmpty()) {
            return "";
        }
        if (requests.getFirst().reason().endsWith("added to the JSON body")) {
            return "Added to the JSON request body as a new field.";
        }
        List<String> places = new ArrayList<>();
        for (ProbeRequest request : requests) {
            String reason = request.reason();
            // The last one: the item's title, which leads the reason, can contain "into" too.
            int at = reason.lastIndexOf(INTO);
            String place = at < 0 ? reason : reason.substring(at + INTO.length());
            if (!places.contains(place)) {
                places.add(place);
            }
        }
        if (places.size() == 1) {
            return "Replaces the " + places.getFirst() + ".";
        }
        List<String> shown = places.subList(0, Math.min(4, places.size()));
        return "Tried in each of " + places.size() + " places: " + String.join(", ", shown)
                + (places.size() > shown.size() ? " and " + (places.size() - shown.size()) + " more" : "")
                + ". The preview shows the first.";
    }

    private static String capitalise(String text) {
        return text.isEmpty() ? text : Character.toUpperCase(text.charAt(0)) + text.substring(1);
    }

    /** The request line, the named headers when present, and the body when there is one. */
    static String requestText(ProbeRequest request, List<String> headers) {
        StringBuilder text = new StringBuilder(request.method()).append(' ').append(request.path());
        for (String name : headers) {
            String value = headerValue(request, name);
            if (value != null) {
                text.append('\n').append(name).append(": ").append(value);
            }
        }
        String line = text.toString();
        if (request.body() == null || request.body().isEmpty()) {
            return line;
        }
        String body = request.body().length() > PREVIEW_BODY_LIMIT
                ? request.body().substring(0, PREVIEW_BODY_LIMIT) + "…"
                : request.body();
        return line + "\n\n" + body;
    }

    /**
     * The value with percent-escapes decoded, or empty if it has none.
     *
     * <p>{@code +} is left alone: in a path or a JSON value it is a plus, and guessing it was a
     * space would change the payload.
     */
    public static String decodedForm(String value) {
        if (value.indexOf('%') < 0) {
            return "";
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream(value.length());
        boolean changed = false;
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '%' && i + 2 < value.length()
                    && hex(value.charAt(i + 1)) >= 0 && hex(value.charAt(i + 2)) >= 0) {
                out.write(hex(value.charAt(i + 1)) * 16 + hex(value.charAt(i + 2)));
                i += 2;
                changed = true;
            } else {
                int codePoint = value.codePointAt(i);
                byte[] bytes = new String(Character.toChars(codePoint)).getBytes(StandardCharsets.UTF_8);
                out.write(bytes, 0, bytes.length);
                i += Character.charCount(codePoint) - 1;
            }
        }
        return changed ? out.toString(StandardCharsets.UTF_8) : "";
    }

    private static String headerValue(ProbeRequest request, String name) {
        for (Map.Entry<String, String> h : request.headers().entrySet()) {
            if (h.getKey().equalsIgnoreCase(name)) {
                return h.getValue();
            }
        }
        return null;
    }

    private static int hex(char c) {
        return Character.digit(c, 16);
    }

    private static String stripParens(String value) {
        String trimmed = value.strip();
        return trimmed.startsWith("(") && trimmed.endsWith(")")
                ? trimmed.substring(1, trimmed.length() - 1).strip()
                : trimmed;
    }

    private static String lowerFirst(String text) {
        return text.isEmpty() ? text : Character.toLowerCase(text.charAt(0)) + text.substring(1);
    }
}
