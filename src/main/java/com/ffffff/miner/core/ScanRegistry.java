package com.ffffff.miner.core;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Every scan the extension can run.
 *
 * <p>Engines register into it during bootstrap; the context menu and the UI read from it.
 * Neither direction imports the other.
 */
public final class ScanRegistry {

    private final Map<String, ScanDescriptor> byId = new LinkedHashMap<>();

    public synchronized void register(ScanDescriptor descriptor) {
        ScanDescriptor existing = byId.putIfAbsent(descriptor.id(), descriptor);
        if (existing != null) {
            throw new IllegalStateException("scan already registered: " + descriptor.id());
        }
    }

    public synchronized Optional<ScanDescriptor> byId(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    /** All scans, ordered by group then by declared order then by label. */
    public synchronized List<ScanDescriptor> all() {
        List<ScanDescriptor> out = new ArrayList<>(byId.values());
        out.sort(Comparator
                .comparingInt((ScanDescriptor d) -> d.group().ordinal())
                .thenComparingInt(ScanDescriptor::order)
                .thenComparing(ScanDescriptor::label));
        return out;
    }

    /** Scans in one group, in display order. */
    public synchronized List<ScanDescriptor> inGroup(FindingType.Group group) {
        return all().stream().filter(d -> d.group() == group).toList();
    }

    public synchronized int size() {
        return byId.size();
    }
}
