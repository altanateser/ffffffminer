package com.ffffff.miner.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ScanRegistryTest {

    private static ScanDescriptor scan(String id, FindingType.Group group, int order) {
        return ScanDescriptor.builder(id, id)
                .group(group)
                .order(order)
                .launcher(request -> {
                })
                .build();
    }

    @Test
    @DisplayName("scans sort by group, then declared order, then label")
    void ordering() {
        ScanRegistry registry = new ScanRegistry();
        registry.register(scan("js-b", FindingType.Group.JS_ANALYSIS, 20));
        registry.register(scan("util", FindingType.Group.UTILITY, 1));
        registry.register(scan("js-a", FindingType.Group.JS_ANALYSIS, 10));
        registry.register(scan("param", FindingType.Group.PARAM_MINING, 5));

        // Group ordinal order is PARAM_MINING, JS_ANALYSIS, UTILITY - the order the
        // context menu renders submenus in.
        assertEquals(List.of("param", "js-a", "js-b", "util"),
                registry.all().stream().map(ScanDescriptor::id).toList());
    }

    @Test
    @DisplayName("registering the same id twice is refused")
    void duplicateIdsRejected() {
        ScanRegistry registry = new ScanRegistry();
        registry.register(scan("dup", FindingType.Group.UTILITY, 1));
        assertThrows(IllegalStateException.class,
                () -> registry.register(scan("dup", FindingType.Group.UTILITY, 2)));
    }

    @Test
    @DisplayName("a descriptor without a launcher cannot be built")
    void launcherIsRequired() {
        assertThrows(NullPointerException.class,
                () -> ScanDescriptor.builder("x", "X").build());
    }

    @Test
    @DisplayName("group filtering returns only that group")
    void groupFiltering() {
        ScanRegistry registry = new ScanRegistry();
        registry.register(scan("a", FindingType.Group.JS_ANALYSIS, 1));
        registry.register(scan("b", FindingType.Group.PARAM_MINING, 1));

        assertEquals(1, registry.inGroup(FindingType.Group.JS_ANALYSIS).size());
        assertEquals(1, registry.inGroup(FindingType.Group.PARAM_MINING).size());
        assertTrue(registry.inGroup(FindingType.Group.UTILITY).isEmpty());
    }

    @Test
    @DisplayName("descriptors carry defaults that the menu relies on")
    void descriptorDefaults() {
        ScanDescriptor d = scan("x", FindingType.Group.UTILITY, 1);
        assertEquals(ScanDescriptor.Requirement.REQUEST, d.requirement());
        assertTrue(!d.expandsSiteMap(), "site-map expansion must be opt-in");
    }

    @Test
    @DisplayName("every finding type belongs to a group the menu can render")
    void everyFindingTypeIsGrouped() {
        for (FindingType type : FindingType.values()) {
            assertTrue(type.group() != null, type + " has no group");
            assertTrue(!type.id().isBlank(), type + " has no stable id");
            assertTrue(!type.title().isBlank(), type + " has no title");
        }
    }

    @Test
    @DisplayName("finding type ids are unique, since they are the persisted identity")
    void findingTypeIdsAreUnique() {
        long distinct = java.util.Arrays.stream(FindingType.values())
                .map(FindingType::id).distinct().count();
        assertEquals(FindingType.values().length, distinct);
    }
}
