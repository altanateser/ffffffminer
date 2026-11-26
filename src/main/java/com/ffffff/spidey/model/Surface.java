package com.ffffff.spidey.model;

import com.ffffff.miner.core.Confidence;

import java.util.List;

/**
 * A feature of the attack surface that a skill recognised on one endpoint template.
 *
 * <p>The layer between "traffic" and "checklist". One surface (this endpoint accepts file
 * uploads) fans out into many checklist items (extension bypass, traversal in filename,
 * SVG XSS...), and grouping them this way is what lets the UI show a tester the shape of
 * the application rather than an undifferentiated list of tests.
 */
public record Surface(
        String id,
        String skillId,
        String title,
        String endpointKey,
        Confidence confidence,
        List<Evidence> evidence) {

    public Surface {
        evidence = evidence == null ? List.of() : List.copyOf(evidence);
        confidence = confidence == null ? Confidence.TENTATIVE : confidence;
    }

    /**
     * Detector confidence as a continuous likelihood multiplier.
     *
     * <p>Derived from how many independent conditions actually fired rather than from the
     * three-value {@link Confidence} bucket, because the bucket does not discriminate enough
     * to rank with. With three confidence levels, three impact levels that matter and three
     * effort levels, a broad skill pack produces long ties precisely where ordering is most
     * valuable - the top of the list. Counting evidence spreads them out on a real signal.
     *
     * <p>Tentative is not scored near zero: a tentative file-upload endpoint is still worth
     * a look. The curve separates, it does not eliminate.
     */
    public double likelihood() {
        double byEvidence = 0.35 + 0.18 * evidence.size();
        return Math.min(1.0, Math.max(0.35, byEvidence));
    }
}
