package com.ffffff.miner.param.engine;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.List;

/**
 * Verifies a probe actually carries the names it claims to.
 *
 * <p>The engine's conclusion is "these names produced no change, therefore none of them
 * exist". That is only sound if they were all genuinely sent. Two things break it
 * silently:
 *
 * <ul>
 *   <li><b>Size.</b> A batch of 4,096 query parameters is an ~88&nbsp;KB URL. nginx,
 *       Apache and Cloudflare all cut well below that. A server that truncates rather
 *       than rejecting returns a normal-looking response, and every name past the cut is
 *       eliminated without ever having been tested.
 *   <li><b>Re-encoding.</b> Montoya may normalise a request when it is rebuilt, so a name
 *       that went into the builder is not guaranteed to appear on the wire.
 * </ul>
 *
 * <p>Both produce the same symptom: a clean, fast, confident "0 found" on a target that
 * does have hidden parameters - the worst kind of failure, because it looks like success.
 */
public final class RequestSanity {

    /** Why a probe was rejected before being sent. */
    public enum Verdict {
        OK,
        /** The built request exceeds what the target will accept intact. */
        TOO_LARGE,
        /** A name did not survive into the request bytes. */
        NAME_MISSING
    }

    public record Check(Verdict verdict, String detail) {
        public boolean ok() {
            return verdict == Verdict.OK;
        }

        static Check pass() {
            return new Check(Verdict.OK, "");
        }
    }

    private RequestSanity() {
    }

    /**
     * Checks a built probe before it is sent.
     *
     * @param maxBytes wire-size limit for this insertion point
     * @param names    the names the request is supposed to carry
     */
    public static Check check(HttpRequest request, List<String> names, int maxBytes) {
        if (names.isEmpty()) {
            return Check.pass();
        }

        int size;
        String wire;
        try {
            wire = request.toString();
            size = wire.length();
        } catch (RuntimeException e) {
            // If the request cannot even be rendered, sending it is not going to help.
            return new Check(Verdict.TOO_LARGE, "request could not be materialised");
        }

        if (size > maxBytes) {
            return new Check(Verdict.TOO_LARGE,
                    size + " bytes exceeds the " + maxBytes + "-byte limit for this "
                            + "insertion point; the target would likely truncate or reject it");
        }

        // Spot-check rather than verify every name: at these batch sizes a full scan of
        // the request per probe would cost more than the request itself. First, last and
        // middle catch both truncation and wholesale re-encoding, which are the two ways
        // this actually goes wrong.
        for (int index : new int[]{0, names.size() / 2, names.size() - 1}) {
            String name = names.get(index);
            if (!wire.contains(name)) {
                return new Check(Verdict.NAME_MISSING,
                        "'" + name + "' did not survive into the request; it would have been "
                                + "reported as absent without ever being tested");
            }
        }
        return Check.pass();
    }
}
