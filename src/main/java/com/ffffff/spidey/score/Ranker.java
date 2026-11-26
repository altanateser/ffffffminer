package com.ffffff.spidey.score;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;

import java.util.List;

/**
 * Orders the checklist so the top of it is worth the tester's afternoon.
 *
 * <p>A broad skill pack against a real application produces hundreds of items. Presented
 * alphabetically, or grouped by host, that is indistinguishable from no help at all - the
 * tester still has to read everything to find the two rows that matter. Ranking is
 * therefore not a nicety; it is most of the product.
 *
 * <p>The score multiplies three things the skill author knows - how bad it would be, how
 * likely the detector thinks it is, how cheap it is to check - by what was actually
 * observed about this endpoint. The observational multipliers are what make the same test
 * rank differently on two endpoints, and they are deliberately modest: they reorder within
 * a band rather than letting a context bonus overturn a difference in impact.
 */
public final class Ranker {

    /** An endpoint that answered 401 or 403 has a real authorization boundary to attack. */
    private static final double AUTHZ_BOUNDARY = 1.30;

    /** Reached with credentials: the interesting half of most applications. */
    private static final double AUTHENTICATED = 1.20;

    /** POST/PUT/PATCH/DELETE - it changes something, so more can go wrong. */
    private static final double STATE_CHANGING = 1.20;

    /**
     * Most an endpoint can gain for being heavily exercised. Applied on a log curve rather
     * than as a threshold: a step function puts every endpoint on one side or the other and
     * so creates exactly the ties it was meant to break.
     */
    private static final double CORE_FUNCTIONALITY = 1.15;

    /** Static assets keep a token score so they sort last without vanishing. */
    private static final double STATIC_ASSET = 0.25;

    /** Highest reachable raw score, used to normalise onto a 0-10 display scale. */
    private static final double MAX_RAW =
            5.0 * AUTHZ_BOUNDARY * AUTHENTICATED * STATE_CHANGING * CORE_FUNCTIONALITY;

    private Ranker() {
    }

    /**
     * Rescores every item against its endpoint and returns them highest first.
     *
     * @param hitCountThreshold the hit count at or above which an endpoint counts as core
     *                          functionality, normally the ninetieth percentile from
     *                          {@link #coreFunctionalityThreshold}
     */
    public static List<ChecklistItem> rank(List<ChecklistItem> items,
                                           java.util.Map<String, EndpointTemplate> byKey,
                                           int hitCountThreshold) {
        return items.stream()
                .map(item -> item.withScore(score(item, byKey.get(item.endpointKey()), hitCountThreshold)))
                .sorted(Ranker::compare)
                .toList();
    }

    public static double score(ChecklistItem item, EndpointTemplate endpoint, int hitCountThreshold) {
        // Effort 1 keeps full weight, 3 keeps a third: a cheap test that might pay off beats
        // an expensive one that probably will, because the tester can do six of them.
        double effortWeight = (4.0 - item.effort()) / 3.0;
        double raw = item.impact() * item.likelihood() * effortWeight;

        if (endpoint != null) {
            if (endpoint.isStatic()) {
                raw *= STATIC_ASSET;
            }
            if (endpoint.sawAuthzBoundary()) {
                raw *= AUTHZ_BOUNDARY;
            }
            if (endpoint.authenticated()) {
                raw *= AUTHENTICATED;
            }
            if (endpoint.stateChanging()) {
                raw *= STATE_CHANGING;
            }
            raw *= trafficWeight(endpoint.hitCount(), hitCountThreshold);
        }

        double scaled = raw / MAX_RAW * 10.0;
        return Math.round(Math.min(10.0, scaled) * 10.0) / 10.0;
    }

    /**
     * How much an endpoint's traffic volume lifts its tests, on a log curve between 1.0 and
     * {@link #CORE_FUNCTIONALITY}.
     *
     * <p>Logarithmic because the difference between one hit and ten says a great deal about
     * whether an endpoint is real, and the difference between a hundred and a thousand says
     * almost nothing.
     */
    private static double trafficWeight(int hits, int reference) {
        if (hits <= 1) {
            return 1.0;
        }
        int scale = Math.max(reference, 2);
        double ratio = Math.log(hits) / Math.log(scale);
        return 1.0 + (CORE_FUNCTIONALITY - 1.0) * Math.min(1.0, ratio);
    }

    /**
     * The ninetieth-percentile hit count, used as the point at which traffic weighting
     * saturates. Falls back to a small constant when there is too little traffic for the
     * percentile to mean anything.
     */
    public static int coreFunctionalityThreshold(List<EndpointTemplate> templates) {
        List<Integer> counts = templates.stream()
                .filter(t -> !t.isStatic())
                .map(EndpointTemplate::hitCount)
                .sorted()
                .toList();
        if (counts.size() < 10) {
            return 8;
        }
        return Math.max(2, counts.get((int) (counts.size() * 0.9)));
    }

    /**
     * Highest score first; closed items sink regardless of score.
     *
     * <p>Sinking rather than hiding: a tester who marked something not-applicable still
     * wants to see it when they come back in a week and wonder whether they checked it.
     */
    private static int compare(ChecklistItem a, ChecklistItem b) {
        boolean aClosed = a.status().isClosed();
        boolean bClosed = b.status().isClosed();
        if (aClosed != bClosed) {
            return aClosed ? 1 : -1;
        }
        int byScore = Double.compare(b.score(), a.score());
        if (byScore != 0) {
            return byScore;
        }
        // Stable tiebreak so the list does not shuffle between identical runs.
        return a.id().compareTo(b.id());
    }
}
