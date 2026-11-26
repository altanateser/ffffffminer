package com.ffffff.spidey.rules;

import com.ffffff.miner.core.RegexEngine;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Ids;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.score.Ranker;
import com.ffffff.spidey.skill.ChecklistTemplate;
import com.ffffff.spidey.skill.Skill;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;

/**
 * Runs the skill pack over a corpus of traffic and produces a ranked checklist.
 *
 * <p>The whole pipeline in one place: collapse traffic into endpoints, evaluate every skill
 * against every endpoint, turn each match into a surface plus its tests, then rank. It is
 * deliberately a pure function of (exchanges, skills) - no Burp, no I/O, no clock beyond the
 * timestamp on new items - which is what lets the entire detection behaviour be tested from
 * a list of synthetic requests in a few milliseconds.
 */
public final class RuleEngine {

    private final List<CompiledSkill> skills;
    private final Map<String, String> skipped;

    private RuleEngine(List<CompiledSkill> skills, Map<String, String> skipped) {
        this.skills = skills;
        this.skipped = skipped;
    }

    /**
     * Compiles a skill pack.
     *
     * <p>A skill that will not compile is set aside with its reason rather than aborting the
     * load. One malformed file in {@code ~/.ffffffminer/spidey/skills} must not take the
     * other twenty-nine with it, and the tester needs to be told which one broke.
     */
    public static RuleEngine compile(List<Skill> pack, RegexEngine engine) {
        List<CompiledSkill> compiled = new ArrayList<>();
        Map<String, String> failures = new LinkedHashMap<>();
        for (Skill skill : pack) {
            if (!skill.isUsable()) {
                if (!skill.enabled()) {
                    continue;
                }
                failures.put(skill.id(), "skill has no match conditions or no checklist entries");
                continue;
            }
            try {
                compiled.add(CompiledSkill.of(skill, engine));
            } catch (RuntimeException e) {
                failures.put(skill.id(), e.getMessage() == null ? e.toString() : e.getMessage());
            }
        }
        return new RuleEngine(List.copyOf(compiled), Map.copyOf(failures));
    }

    public List<CompiledSkill> skills() {
        return skills;
    }

    public Map<String, String> skipped() {
        return skipped;
    }

    public AnalysisResult analyze(List<HttpExchange> exchanges) {
        return analyze(exchanges, () -> false);
    }

    /**
     * Analyses a corpus.
     *
     * @param cancelled polled between endpoints so a run over a large history aborts
     *                  promptly. Partial results are returned rather than discarded: a
     *                  tester who cancels after thirty seconds should keep what was found.
     */
    public AnalysisResult analyze(List<HttpExchange> exchanges, BooleanSupplier cancelled) {
        List<EndpointTemplate> templates = TemplateBuilder.build(exchanges);

        Map<String, HttpExchange> byId = new HashMap<>();
        for (HttpExchange e : exchanges) {
            byId.put(e.id(), e);
        }

        List<Surface> surfaces = new ArrayList<>();
        List<ChecklistItem> items = new ArrayList<>();

        for (EndpointTemplate template : templates) {
            if (cancelled.getAsBoolean()) {
                break;
            }
            MatchContext ctx = new MatchContext(template, exemplars(template, byId));
            for (CompiledSkill compiled : skills) {
                CompiledSkill.Match match = compiled.evaluate(ctx);
                if (!match.matched()) {
                    continue;
                }
                Skill skill = compiled.skill();
                List<ChecklistTemplate> applicable = new ArrayList<>();
                for (ChecklistTemplate test : skill.checklist()) {
                    if (compiled.testApplies(test.id(), ctx)) {
                        applicable.add(test);
                    }
                }
                // A skill whose every test is ruled out here has nothing to offer this endpoint;
                // listing it would put an empty group in the tree.
                if (!skill.checklist().isEmpty() && applicable.isEmpty()) {
                    continue;
                }
                String surfaceId = Ids.of(template.key(), skill.id());
                Surface surface = new Surface(surfaceId, skill.id(), skill.title(),
                        template.key(), match.confidence(), match.evidence());
                surfaces.add(surface);

                for (ChecklistTemplate test : applicable) {
                    items.add(toItem(template, skill, test, surfaceId, surface.likelihood()));
                }
            }
        }

        int threshold = Ranker.coreFunctionalityThreshold(templates);
        Map<String, EndpointTemplate> byKey = new HashMap<>();
        for (EndpointTemplate t : templates) {
            byKey.put(t.key(), t);
        }
        List<ChecklistItem> ranked = Ranker.rank(items, byKey, threshold);

        return new AnalysisResult(templates, List.copyOf(surfaces), ranked, skipped);
    }

    /** The exemplar requests kept for an endpoint, in the order they were recorded. */
    private static List<HttpExchange> exemplars(EndpointTemplate template, Map<String, HttpExchange> byId) {
        List<HttpExchange> out = new ArrayList<>(template.exampleExchangeIds().size());
        for (String id : template.exampleExchangeIds()) {
            HttpExchange e = byId.get(id);
            if (e != null) {
                out.add(e);
            }
        }
        return out;
    }

    private static ChecklistItem toItem(EndpointTemplate template, Skill skill,
                                        ChecklistTemplate test, String surfaceId, double likelihood) {
        List<String> owasp = test.owaspTags().isEmpty() ? skill.owaspTags() : test.owaspTags();
        List<String> refs = test.references().isEmpty() ? skill.references() : test.references();
        return new ChecklistItem(
                ChecklistItem.idFor(template.key(), skill.id(), test.id()),
                surfaceId,
                template.key(),
                skill.id(),
                test.id(),
                test.title(),
                test.rationale(),
                test.impact(),
                likelihood * test.likelihood(),
                test.effort(),
                0.0,
                ItemStatus.TODO,
                Origin.SKILL_RULE,
                test.payloads(),
                refs,
                owasp,
                "",
                Instant.EPOCH);
    }
}
