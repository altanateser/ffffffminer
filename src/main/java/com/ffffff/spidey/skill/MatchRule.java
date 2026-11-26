package com.ffffff.spidey.skill;

import java.util.List;

/**
 * A skill's trigger: the usual all/any/none shape.
 *
 * <p>Semantics are the obvious ones, with one decision worth stating: an <em>empty</em>
 * {@code all} or {@code any} is vacuously satisfied, but a rule with no conditions at all
 * never fires. A skill that matched everything would bury the checklist, and an author who
 * writes an empty match block has almost certainly made a mistake rather than meant it.
 */
public record MatchRule(List<Condition> all, List<Condition> any, List<Condition> none) {

    public MatchRule {
        all = all == null ? List.of() : List.copyOf(all);
        any = any == null ? List.of() : List.copyOf(any);
        none = none == null ? List.of() : List.copyOf(none);
    }

    public static MatchRule empty() {
        return new MatchRule(List.of(), List.of(), List.of());
    }

    public boolean isEmpty() {
        return all.isEmpty() && any.isEmpty() && none.isEmpty();
    }

    public List<Condition> allConditions() {
        return java.util.stream.Stream.of(all, any, none).flatMap(List::stream).toList();
    }
}
