package com.ffffff.spidey.ui;

import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.normalize.TemplateBuilder;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.swing.JTree;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Container;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Choosing what the AI pass reviews: whole hosts, single endpoints, and remembering both.
 */
class AiScopePanelTest {

    private static final String TARGET = "spm-tech.co";
    private static final String ANALYTICS = "www.google-analytics.com";

    private static List<EndpointTemplate> templates(String... hostAndPath) {
        List<HttpExchange> traffic = Arrays.stream(hostAndPath).map(hp -> {
            String[] parts = hp.split(" ", 2);
            return Fixtures.get(parts[1]).host(parts[0]).build();
        }).toList();
        return TemplateBuilder.build(traffic);
    }

    private static final List<EndpointTemplate> START = templates(
            TARGET + " /login", TARGET + " /api/v2/me", TARGET + " /api/v2/orders",
            ANALYTICS + " /collect", ANALYTICS + " /g/collect",
            "fonts.googleapis.com /css2");

    private static String key(List<EndpointTemplate> list, String host, String path) {
        return list.stream().filter(t -> t.host().equals(host) && t.templatePath().equals(path))
                .findFirst().orElseThrow().key();
    }

    private static <T> T onEdt(java.util.concurrent.Callable<T> work) throws Exception {
        AtomicReference<T> out = new AtomicReference<>();
        AtomicReference<Exception> failure = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            try {
                out.set(work.call());
            } catch (Exception e) {
                failure.set(e);
            }
        });
        if (failure.get() != null) {
            throw failure.get();
        }
        return out.get();
    }

    @Test
    @DisplayName("by default everything is chosen, and the count says so")
    void everythingByDefault() throws Exception {
        AiScopePanel panel = onEdt(() -> new AiScopePanel(START, SpideyContext.AiScope.EVERYTHING, Set.of(), false));

        assertEquals(6, panel.selectedKeys().size());
        assertEquals("6 of 6 endpoints selected, on 3 of 3 hosts", panel.countText());
    }

    @Test
    @DisplayName("unticking a host is remembered as the host, so what it gains later stays out")
    void hostExclusionCoversNewEndpoints() throws Exception {
        AiScopePanel panel = onEdt(() -> new AiScopePanel(START, SpideyContext.AiScope.EVERYTHING, Set.of(), false));
        onEdt(() -> {
            panel.toggleHost(ANALYTICS);
            return null;
        });
        SpideyContext.AiScope remembered = panel.rememberedScope();
        assertEquals(Set.of(ANALYTICS), remembered.excludedHosts());
        assertTrue(remembered.excludedKeys().isEmpty());

        List<EndpointTemplate> later = templates(
                TARGET + " /login", TARGET + " /api/v2/me", TARGET + " /api/v2/orders", TARGET + " /api/v2/cart",
                ANALYTICS + " /collect", ANALYTICS + " /g/collect", ANALYTICS + " /j/collect",
                "fonts.googleapis.com /css2");
        AiScopePanel next = onEdt(() -> new AiScopePanel(later, remembered, Set.of(), false));
        Set<String> chosen = next.selectedKeys();
        assertFalse(chosen.contains(key(later, ANALYTICS, "/j/collect")), "a new analytics endpoint stays out");
        assertTrue(chosen.contains(key(later, TARGET, "/api/v2/cart")), "a new target endpoint is in");
        assertEquals(5, chosen.size());
    }

    @Test
    @DisplayName("unticking one endpoint is remembered as that endpoint only")
    void endpointExclusionIsNarrow() throws Exception {
        AiScopePanel panel = onEdt(() -> new AiScopePanel(START, SpideyContext.AiScope.EVERYTHING, Set.of(), false));
        String login = key(START, TARGET, "/login");
        onEdt(() -> {
            panel.toggleEndpoint(login);
            return null;
        });

        SpideyContext.AiScope remembered = panel.rememberedScope();
        assertEquals(Set.of(login), remembered.excludedKeys());
        assertTrue(remembered.excludedHosts().isEmpty());
        assertEquals("5 of 6 endpoints selected, on 3 of 3 hosts", panel.countText());
    }

    @Test
    @DisplayName("the tree selection is offered, and the right-click path starts from it")
    void treeSelection() throws Exception {
        String me = key(START, TARGET, "/api/v2/me");
        AiScopePanel panel = onEdt(() -> new AiScopePanel(START, SpideyContext.AiScope.EVERYTHING,
                Set.of(me, "not-a-candidate"), true));

        assertEquals(Set.of(me), panel.selectedKeys(), "only the selection, and only real candidates");
        onEdt(() -> {
            panel.setAll(false);
            return null;
        });
        assertEquals("Nothing selected - tick at least one endpoint.", panel.countText());
        onEdt(() -> {
            panel.useTreeSelection();
            return null;
        });
        assertEquals(Set.of(me), panel.selectedKeys());
    }

    @Test
    @DisplayName("the filter narrows the list without changing what is chosen")
    void filterDoesNotChangeChoice() throws Exception {
        AiScopePanel panel = onEdt(() -> new AiScopePanel(START, SpideyContext.AiScope.EVERYTHING, Set.of(), false));
        Set<String> hosts = onEdt(() -> {
            panel.setFilter("google");
            JTree tree = findTree(panel.component());
            Object root = tree.getModel().getRoot();
            return java.util.stream.IntStream.range(0, tree.getModel().getChildCount(root))
                    .mapToObj(i -> tree.getModel().getChild(root, i).toString())
                    .collect(Collectors.toSet());
        });
        assertEquals(Set.of(ANALYTICS, "fonts.googleapis.com"), hosts);
        assertEquals(6, panel.selectedKeys().size(), "filtering hides, it does not untick");
    }

    private static JTree findTree(Component root) {
        Deque<Component> todo = new ArrayDeque<>(List.of(root));
        while (!todo.isEmpty()) {
            Component c = todo.pop();
            if (c instanceof JTree tree) {
                return tree;
            }
            if (c instanceof Container container) {
                todo.addAll(Arrays.asList(container.getComponents()));
            }
        }
        throw new AssertionError("no tree");
    }
}
