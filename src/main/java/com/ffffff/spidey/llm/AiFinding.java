package com.ffffff.spidey.llm;

/**
 * One thing a model proposed, after validation.
 *
 * @param endpointKey the endpoint it refers to, already resolved from the batch index
 * @param category    a skill id - constrained by the schema enum, so it is always a real one
 * @param evidence    text the model claims supports this, verified to be a literal substring
 *                    of what it was shown
 */
public record AiFinding(
        String endpointKey,
        String category,
        String title,
        String rationale,
        String evidence,
        String payload,
        String confidence) {

    public AiFinding {
        title = title == null ? "" : title.strip();
        rationale = rationale == null ? "" : rationale.strip();
        evidence = evidence == null ? "" : evidence.strip();
        payload = payload == null ? "" : payload.strip();
        confidence = confidence == null || confidence.isBlank() ? "low" : confidence.toLowerCase();
    }

    /** Maps the model's own confidence onto the ranker's likelihood scale. */
    public double likelihood() {
        return switch (confidence) {
            case "high" -> 0.55;
            case "medium" -> 0.4;
            default -> 0.25;
        };
    }
}
