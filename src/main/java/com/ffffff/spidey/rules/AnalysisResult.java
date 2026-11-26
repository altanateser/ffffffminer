package com.ffffff.spidey.rules;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Surface;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

/**
 * Everything one analysis pass produced: the endpoints, what was recognised on them, and
 * the resulting checklist.
 *
 * @param skippedSkills skills that failed to compile, by id, with the reason. Surfaced in
 *                      the Skills pane rather than logged and forgotten - a skill that
 *                      silently stopped matching is indistinguishable from a clean target.
 */
public record AnalysisResult(
        List<EndpointTemplate> templates,
        List<Surface> surfaces,
        List<ChecklistItem> checklist,
        Map<String, String> skippedSkills) {

    public AnalysisResult {
        templates = templates == null ? List.of() : List.copyOf(templates);
        surfaces = surfaces == null ? List.of() : List.copyOf(surfaces);
        checklist = checklist == null ? List.of() : List.copyOf(checklist);
        skippedSkills = skippedSkills == null ? Map.of() : Map.copyOf(skippedSkills);
    }

    public static AnalysisResult empty() {
        return new AnalysisResult(List.of(), List.of(), List.of(), Map.of());
    }

    public Map<String, EndpointTemplate> templatesByKey() {
        return templates.stream().collect(Collectors.toMap(
                EndpointTemplate::key, Function.identity(), (a, b) -> a));
    }

    public Map<String, Surface> surfacesById() {
        return surfaces.stream().collect(Collectors.toMap(
                Surface::id, Function.identity(), (a, b) -> a));
    }

    /** Endpoints that carry at least one recognised surface - the ones worth showing first. */
    public long interestingEndpointCount() {
        return surfaces.stream().map(Surface::endpointKey).distinct().count();
    }
}
