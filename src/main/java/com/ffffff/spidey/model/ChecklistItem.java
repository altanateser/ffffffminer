package com.ffffff.spidey.model;

import java.time.Instant;
import java.util.List;

/**
 * One test to perform against one endpoint, with the payloads to perform it.
 *
 * <p>The unit of work a tester actually interacts with. Everything upstream - normalization,
 * skills, rules, the LLM - exists to produce a good ranked list of these.
 *
 * <p>{@code id} is derived from {@code endpointKey + skillId + testId} and nothing else.
 * Notably it does <em>not</em> include the score, the payloads or the rationale, all of
 * which change when a skill is edited. That is intentional: improving a skill must not
 * orphan the tester's existing status and notes.
 */
public record ChecklistItem(
        String id,
        String surfaceId,
        String endpointKey,
        String skillId,
        String testId,
        String title,
        String rationale,
        int impact,
        double likelihood,
        int effort,
        double score,
        ItemStatus status,
        Origin origin,
        List<Payload> payloads,
        List<String> references,
        List<String> owaspTags,
        String notes,
        Instant updated) {

    public ChecklistItem {
        title = title == null ? "" : title;
        rationale = rationale == null ? "" : rationale;
        notes = notes == null ? "" : notes;
        payloads = payloads == null ? List.of() : List.copyOf(payloads);
        references = references == null ? List.of() : List.copyOf(references);
        owaspTags = owaspTags == null ? List.of() : List.copyOf(owaspTags);
        status = status == null ? ItemStatus.TODO : status;
        origin = origin == null ? Origin.SKILL_RULE : origin;
        impact = clamp(impact, 1, 5);
        effort = clamp(effort, 1, 3);
    }

    private static int clamp(int v, int lo, int hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    public static String idFor(String endpointKey, String skillId, String testId) {
        return Ids.of(endpointKey, skillId, testId);
    }

    public boolean hasDestructivePayload() {
        return payloads.stream().anyMatch(Payload::destructive);
    }

    /**
     * Carries the tester's own state across a re-analysis.
     *
     * <p>Called when a fresh run produces an item whose id already exists in the sidecar.
     * The new item wins on everything the skill owns - title, payloads, score, rationale -
     * and the stored item wins on everything the tester owns. Getting this backwards would
     * silently discard an engagement's worth of work, so it lives in one place.
     */
    public ChecklistItem mergeUserState(ChecklistItem existing) {
        if (existing == null) {
            return this;
        }
        return new ChecklistItem(
                id, surfaceId, endpointKey, skillId, testId, title, rationale,
                impact, likelihood, effort, score,
                existing.status(),
                existing.origin() == Origin.MANUAL ? Origin.MANUAL : origin,
                payloads, references, owaspTags,
                existing.notes(),
                existing.updated());
    }

    public ChecklistItem withStatus(ItemStatus newStatus) {
        return new ChecklistItem(id, surfaceId, endpointKey, skillId, testId, title, rationale,
                impact, likelihood, effort, score, newStatus, origin,
                payloads, references, owaspTags, notes, Instant.now());
    }

    public ChecklistItem withNotes(String newNotes) {
        return new ChecklistItem(id, surfaceId, endpointKey, skillId, testId, title, rationale,
                impact, likelihood, effort, score, status, origin,
                payloads, references, owaspTags, newNotes, Instant.now());
    }

    public ChecklistItem withScore(double newScore) {
        return new ChecklistItem(id, surfaceId, endpointKey, skillId, testId, title, rationale,
                impact, likelihood, effort, newScore, status, origin,
                payloads, references, owaspTags, notes, updated);
    }
}
