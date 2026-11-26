package com.ffffff.spidey.skill;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.probe.AttackPlanner;
import com.ffffff.spidey.probe.PayloadGuide;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * What every built-in skill owes the tester, checked across the whole pack so a new skill
 * cannot ship without it.
 */
class SkillQualityTest {

    private static final List<Skill> PACK = SkillLoader.loadBuiltIns().skills();

    @Test
    @DisplayName("every payload says what a success looks like")
    void everyPayloadHasAnExpectation() {
        List<String> missing = new ArrayList<>();
        for (Skill skill : PACK) {
            for (var test : skill.checklist()) {
                for (Payload p : test.payloads()) {
                    if (p.expect().isBlank()) {
                        missing.add(skill.id() + "/" + test.id() + "/" + p.name());
                    }
                }
            }
        }
        assertTrue(missing.isEmpty(), "payloads with no expect: " + missing);
    }

    @Test
    @DisplayName("every skill has a reference, instructions for the model, and a response signal")
    void everySkillIsComplete() {
        List<String> problems = new ArrayList<>();
        for (Skill skill : PACK) {
            if (skill.references().isEmpty()) {
                problems.add(skill.id() + ": no references");
            }
            if (skill.instructions().isBlank()) {
                problems.add(skill.id() + ": no instructions for the model");
            }
            ChecklistItem item = new ChecklistItem("i", "s", "k", skill.id(), "t", "x", "r", 1, 1, 1, 1,
                    ItemStatus.TODO, Origin.SKILL_RULE, List.of(), List.of(), List.of(), "", Instant.EPOCH);
            String expect = PayloadGuide.explain(item, Payload.of("n", "v"), null).expect();
            if (expect.startsWith("Compare with the original response")) {
                problems.add(skill.id() + ": no response signal for model-suggested payloads");
            }
        }
        assertTrue(problems.isEmpty(), problems.toString());
    }

    @Test
    @DisplayName("a payload shaped like a request header is one the planner can set, or a manual step")
    void headerShapedPayloadsAreSendable() {
        List<String> wrong = new ArrayList<>();
        for (Skill skill : PACK) {
            for (var test : skill.checklist()) {
                for (Payload p : test.payloads()) {
                    String v = p.value().strip();
                    int colon = v.indexOf(": ");
                    if (colon <= 0 || colon > 30 || AttackPlanner.isInstruction(v)) {
                        continue;
                    }
                    String name = v.substring(0, colon);
                    boolean tokenLike = name.chars().allMatch(c -> Character.isLetterOrDigit(c) || c == '-');
                    if (tokenLike && Character.isUpperCase(name.charAt(0)) && AttackPlanner.HeaderPayload.parse(v) == null) {
                        wrong.add(skill.id() + "/" + test.id() + ": " + v);
                    }
                }
            }
        }
        assertTrue(wrong.isEmpty(), "looks like a header but would be pasted into a parameter: " + wrong);
    }
}
