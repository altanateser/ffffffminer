package com.ffffff.spidey.skill;

import com.ffffff.spidey.model.Payload;

import java.util.List;

/**
 * One test a skill emits when it matches, before it is bound to a specific endpoint.
 *
 * <p>{@code impact} and {@code effort} are the skill author's judgement of the test in the
 * abstract; the ranker combines them with what was actually observed about the endpoint to
 * produce the score. Keeping them separate means a skill stays portable - the author does
 * not have to guess how important their test will be on somebody else's target.
 *
 * <p>{@code when} is an optional condition scoping the test to the endpoints it actually
 * applies to. Without it a skill emits every one of its tests on every endpoint it matches,
 * which is how a checklist ends up claiming a policy is Report-Only on a page whose policy is
 * enforced, or proposing an XXE test against an avatar upload that only accepts PNGs. One
 * wrong item teaches a tester to skim the rest, so the ability to say "this test only applies
 * when..." is worth more than another dozen tests.
 *
 * <p>{@code likelihood} is the third, and it exists because surface confidence and test
 * confidence are different things that were previously conflated. Detecting "this is a REST
 * API" can be certain while "an older version is still reachable" remains a guess. Without
 * this, a broad skill that matches many weak signals earns maximum confidence and floods the
 * top of the checklist ahead of a narrow skill that observed the actual flaw - which is
 * exactly backwards. Speculative tests should declare a lower value; tests evidenced
 * directly from the traffic keep 1.0.
 */
public record ChecklistTemplate(
        String id,
        String title,
        String rationale,
        int impact,
        int effort,
        double likelihood,
        List<Payload> payloads,
        List<String> references,
        List<String> owaspTags,
        MatchRule when) {

    public ChecklistTemplate {
        title = title == null || title.isBlank() ? id : title;
        rationale = rationale == null ? "" : rationale;
        payloads = payloads == null ? List.of() : List.copyOf(payloads);
        references = references == null ? List.of() : List.copyOf(references);
        owaspTags = owaspTags == null ? List.of() : List.copyOf(owaspTags);
        when = when == null ? MatchRule.empty() : when;
        impact = Math.max(1, Math.min(5, impact));
        effort = Math.max(1, Math.min(3, effort));
        likelihood = likelihood <= 0 ? 1.0 : Math.min(1.0, likelihood);
    }
}
