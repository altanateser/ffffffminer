package com.ffffff.spidey.skill;

import java.util.List;
import java.util.Map;

/**
 * One {@code SKILL.md}: a detector, the tests it produces, and the instructions the local
 * model is given for this kind of surface.
 *
 * <p>Holding all three in one file is the point of the format. The thing that knows how to
 * recognise a file upload is also the thing that knows what to test on one and how to brief
 * a model about it, so they cannot drift apart, and extending spidEy's coverage is writing
 * a markdown file rather than editing Java.
 *
 * @param instructions the markdown body, used verbatim as the system prompt for this
 *                     surface when the AI pass runs
 * @param source       where this was loaded from, for the Skills pane and error messages
 */
public record Skill(
        String id,
        String name,
        long version,
        boolean enabled,
        String title,
        List<String> owaspTags,
        MatchRule match,
        Map<String, String> captures,
        List<ChecklistTemplate> checklist,
        List<String> references,
        String instructions,
        String source) {

    public Skill {
        name = name == null || name.isBlank() ? id : name;
        title = title == null || title.isBlank() ? name : title;
        owaspTags = owaspTags == null ? List.of() : List.copyOf(owaspTags);
        match = match == null ? MatchRule.empty() : match;
        captures = captures == null ? Map.of() : Map.copyOf(captures);
        checklist = checklist == null ? List.of() : List.copyOf(checklist);
        references = references == null ? List.of() : List.copyOf(references);
        instructions = instructions == null ? "" : instructions;
        source = source == null ? "" : source;
    }

    /** A skill with no trigger or no tests cannot contribute anything. */
    public boolean isUsable() {
        return enabled && !match.isEmpty() && !checklist.isEmpty();
    }
}
