package com.ffffff.spidey.rules;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.spidey.model.Evidence;
import com.ffffff.spidey.skill.ChecklistTemplate;
import com.ffffff.spidey.skill.Condition;
import com.ffffff.spidey.skill.MatchRule;
import com.ffffff.spidey.skill.Skill;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * A skill with its conditions compiled once, ready to run against many endpoints.
 *
 * <p>Compilation is separated from evaluation because a skill's patterns are compiled once
 * per reload but evaluated once per endpoint per skill - on a large engagement that is
 * thirty skills across eight hundred templates, and recompiling a regex inside that loop
 * would dominate the runtime.
 */
public final class CompiledSkill {

    private final Skill skill;
    private final List<Matchers.Matcher> all;
    private final List<Matchers.Matcher> any;
    private final List<Matchers.Matcher> none;

    /** Per-test conditions, by test id. Absent means the test always applies. */
    private final Map<String, CompiledSkill> perItem;

    private CompiledSkill(Skill skill, List<Matchers.Matcher> all,
                          List<Matchers.Matcher> any, List<Matchers.Matcher> none,
                          Map<String, CompiledSkill> perItem) {
        this.skill = skill;
        this.all = all;
        this.any = any;
        this.none = none;
        this.perItem = perItem == null ? Map.of() : Map.copyOf(perItem);
    }

    /**
     * Compiles a skill.
     *
     * @throws Matchers.UnknownVerbException if any condition names an unknown verb or
     *                                       carries a pattern neither regex engine accepts
     */
    public static CompiledSkill of(Skill skill, RegexEngine engine) {
        Map<String, CompiledSkill> perItem = new LinkedHashMap<>();
        for (ChecklistTemplate test : skill.checklist()) {
            if (!test.when().isEmpty()) {
                perItem.put(test.id(), forRule(skill, test.when(), engine));
            }
        }
        return new CompiledSkill(skill,
                compileAll(skill, skill.match().all(), engine),
                compileAll(skill, skill.match().any(), engine),
                compileAll(skill, skill.match().none(), engine),
                perItem);
    }

    private static CompiledSkill forRule(Skill skill, MatchRule rule, RegexEngine engine) {
        return new CompiledSkill(skill,
                compileAll(skill, rule.all(), engine),
                compileAll(skill, rule.any(), engine),
                compileAll(skill, rule.none(), engine),
                Map.of());
    }

    /**
     * Whether one test applies to this endpoint.
     *
     * <p>A test with no {@code when} always applies, which keeps every existing skill working
     * unchanged and makes the feature something an author opts into for the tests that need it.
     */
    public boolean testApplies(String testId, MatchContext ctx) {
        CompiledSkill condition = perItem.get(testId);
        return condition == null || condition.evaluate(ctx).matched();
    }

    private static List<Matchers.Matcher> compileAll(Skill skill, List<Condition> conditions, RegexEngine engine) {
        List<Matchers.Matcher> out = new ArrayList<>(conditions.size());
        for (Condition c : conditions) {
            out.add(Matchers.compile(skill.id(), c, engine));
        }
        return List.copyOf(out);
    }

    public Skill skill() {
        return skill;
    }

    /** The outcome of running one skill against one endpoint. */
    public record Match(boolean matched, Confidence confidence, List<Evidence> evidence) {

        static final Match NO = new Match(false, Confidence.TENTATIVE, List.of());
    }

    /**
     * Evaluates this skill against one endpoint.
     *
     * <p>Confidence is derived from how many independent conditions fired, rather than
     * declared by the author. Corroboration is the honest signal: an upload endpoint
     * recognised by its content type <em>and</em> a {@code filename=} in the body <em>and</em>
     * an {@code /avatar} path is a surer thing than one recognised by a path regex alone,
     * and the ranking should reflect that without the author having to estimate it.
     *
     * <p>Counting matched conditions rather than crediting the presence of an {@code all}
     * block matters: a required condition is often a cheap filter such as
     * {@code endpoint.is_static: false}, which excludes noise but is not evidence of
     * anything. Treating that as proof would rank every skill that bothers to filter above
     * every skill that does not.
     */
    public Match evaluate(MatchContext ctx) {
        List<Evidence> evidence = new ArrayList<>();

        for (Matchers.Matcher matcher : none) {
            if (matcher.test(ctx).isPresent()) {
                return Match.NO;
            }
        }

        for (Matchers.Matcher matcher : all) {
            Optional<Evidence> hit = matcher.test(ctx);
            if (hit.isEmpty()) {
                return Match.NO;
            }
            evidence.add(hit.get());
        }

        int anyHits = 0;
        for (Matchers.Matcher matcher : any) {
            Optional<Evidence> hit = matcher.test(ctx);
            if (hit.isPresent()) {
                anyHits++;
                evidence.add(hit.get());
            }
        }
        if (!any.isEmpty() && anyHits == 0) {
            return Match.NO;
        }

        return new Match(true, confidenceFor(evidence.size()), List.copyOf(evidence));
    }

    private static Confidence confidenceFor(int matchedConditions) {
        if (matchedConditions >= 3) {
            return Confidence.CERTAIN;
        }
        if (matchedConditions == 2) {
            return Confidence.FIRM;
        }
        return Confidence.TENTATIVE;
    }
}
