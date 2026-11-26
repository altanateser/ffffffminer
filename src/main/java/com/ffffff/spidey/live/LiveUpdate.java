package com.ffffff.spidey.live;

import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.rules.AnalysisResult;

import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * One live re-analysis, and what it found that the previous one had not.
 *
 * @param newSurfaces surfaces present now that were absent last time - the "first upload
 *                    endpoint seen" moments live mode exists to catch
 */
public record LiveUpdate(AnalysisResult result, List<Surface> newSurfaces, int corpusSize, long millis) {

    public LiveUpdate {
        newSurfaces = newSurfaces == null ? List.of() : List.copyOf(newSurfaces);
    }

    /**
     * Surfaces in {@code next} that {@code previous} did not have.
     *
     * <p>Compared by surface id, which is a pure function of endpoint and skill, so the same
     * surface found again on a later pass is never reported as new.
     */
    public static List<Surface> newSurfaces(AnalysisResult previous, AnalysisResult next) {
        Set<String> before = new HashSet<>();
        if (previous != null) {
            previous.surfaces().forEach(s -> before.add(s.id()));
        }
        return next.surfaces().stream().filter(s -> !before.contains(s.id())).toList();
    }
}
