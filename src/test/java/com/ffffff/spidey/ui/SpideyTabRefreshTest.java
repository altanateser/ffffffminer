package com.ffffff.spidey.ui;

import burp.api.montoya.MontoyaApi;
import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.config.SettingsStore;
import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.TaskHandle;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.miner.task.TaskState;
import com.ffffff.miner.testing.FakeMontoya;
import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.testing.Fixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JTable;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.TreePath;
import java.awt.Component;
import java.awt.Container;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.Callable;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * The real spidEy tab, driven the way Burp drives it: results published from a worker
 * thread, the tab refreshed on the EDT.
 *
 * <p>Regression for what showed up in Burp: every refresh - an edit, a live update, an AI
 * payloads result - blanked the detail panel to "Select a checklist item", and the payload
 * list printed {@code Payload[name=..., value=...]}.
 */
class SpideyTabRefreshTest {

    private static final String NOTHING_SELECTED = "Select a checklist item";

    @TempDir
    Path dir;

    private TaskManager tasks;
    private SpideyContext context;
    private SpideyTab tab;

    @BeforeEach
    void setUp() throws Exception {
        MinerLog.Tagged log = new MinerLog(null, 500).tagged("ui");
        SettingsRegistry settings = new SettingsRegistry(
                new SettingsStore(Optional.of(dir.resolve("settings.json")), null, log), log);
        CoreSettings core = new CoreSettings(settings);
        tasks = new TaskManager(settings, core, log);
        MontoyaApi api = FakeMontoya.builder().build().api();
        context = new SpideyContext(api, log, tasks, new DefaultRegexEngine(log), dir.resolve("skills"),
                new MinerHttpClient(api, tasks.limiter(), log));
        onEdt(() -> {
            tab = new SpideyTab(context);
            return null;
        });
        analyze(traffic(6));
    }

    @AfterEach
    void tearDown() {
        context.shutdown();
        tasks.close();
    }

    @Test
    @DisplayName("editing another item keeps the selected item open")
    void editElsewhereKeepsSelection() throws Exception {
        String chosen = select(1);
        String title = text("spidey.detail.title");
        assertNotEquals(NOTHING_SELECTED, title);

        ChecklistItem other = context.result().checklist().stream()
                .filter(i -> !i.id().equals(chosen)).findFirst().orElseThrow();
        context.setStatus(other.id(), ItemStatus.IN_PROGRESS);
        flushEdt();

        assertEquals(chosen, selectedId(), "the row selection must survive the refresh");
        assertEquals(title, text("spidey.detail.title"), "the detail panel must not blank");
    }

    @Test
    @DisplayName("a re-analysis with new traffic, as live mode does, keeps the selected item open")
    void reanalysisKeepsSelection() throws Exception {
        String chosen = select(0);
        String title = text("spidey.detail.title");

        analyze(traffic(9));

        assertEquals(chosen, selectedId());
        assertEquals(title, text("spidey.detail.title"));
    }

    @Test
    @DisplayName("payload rows read as name → value, never as a record dump")
    void payloadRowsAreReadable() throws Exception {
        int row = onEdt(() -> {
            JTable table = find(JTable.class, "spidey.checklist");
            ChecklistTableModel model = (ChecklistTableModel) table.getModel();
            for (int i = 0; i < model.getRowCount(); i++) {
                if (!model.itemAt(i).payloads().isEmpty()) {
                    return i;
                }
            }
            return -1;
        });
        assertTrue(row >= 0, "the fixture traffic should produce an item with payloads");
        select(row);

        List<String> rows = onEdt(() -> {
            JList<?> list = find(JList.class, "spidey.detail.payloads");
            List<String> out = new ArrayList<>();
            for (int i = 0; i < list.getModel().getSize(); i++) {
                out.add(String.valueOf(list.getModel().getElementAt(i)));
            }
            return out;
        });
        assertFalse(rows.isEmpty());
        for (String text : rows) {
            assertFalse(text.startsWith("Payload["), "raw record text in the list: " + text);
        }
        assertTrue(onEdt(() -> ((JList<?>) find(JList.class, "spidey.detail.payloads"))
                .getScrollableTracksViewportWidth()), "rows fit the list, so a row's status is never off to the side");
    }

    @Test
    @DisplayName("the tree filter the tester chose survives a refresh")
    void treeFilterSurvives() throws Exception {
        String label = onEdt(() -> {
            JTree tree = find(JTree.class, "spidey.surfaces");
            DefaultMutableTreeNode root = (DefaultMutableTreeNode) tree.getModel().getRoot();
            DefaultMutableTreeNode skill = (DefaultMutableTreeNode) root.getFirstChild().getChildAt(0);
            tree.setSelectionPath(new TreePath(skill.getPath()));
            return skill.toString();
        });
        int filteredRows = onEdt(() -> find(JTable.class, "spidey.checklist").getRowCount());
        int allRows = context.result().checklist().size();
        assertTrue(filteredRows < allRows, "selecting a skill node should narrow the table");

        ChecklistItem any = context.result().checklist().getFirst();
        context.setStatus(any.id(), ItemStatus.IN_PROGRESS);
        flushEdt();

        String after = onEdt(() -> {
            TreePath path = find(JTree.class, "spidey.surfaces").getSelectionPath();
            return path == null ? null : path.getLastPathComponent().toString();
        });
        assertEquals(label, after, "the tree selection must be put back");
        assertEquals(filteredRows, (int) onEdt(() -> find(JTable.class, "spidey.checklist").getRowCount()),
                "and the table must stay filtered by it");
    }

    @Test
    @DisplayName("with nothing selected, AI payloads is not left clickable")
    void aiButtonFollowsSelection() throws Exception {
        boolean enabled = onEdt(() -> find(JButton.class, "spidey.detail.aiPayloads").isEnabled());
        assertFalse(enabled);
        assertEquals(NOTHING_SELECTED, text("spidey.detail.title"));
    }

    @Test
    @DisplayName("a click on an endpoint under a skill shows that skill's items for that endpoint")
    void treeClickUnderSkillFiltersBySkill() throws Exception {
        String skill = onEdt(() -> {
            JTree tree = find(JTree.class, "spidey.surfaces");
            DefaultMutableTreeNode root = (DefaultMutableTreeNode) tree.getModel().getRoot();
            DefaultMutableTreeNode host = (DefaultMutableTreeNode) root.getFirstChild();
            for (int i = 0; i < host.getChildCount(); i++) {
                DefaultMutableTreeNode skillNode = (DefaultMutableTreeNode) host.getChildAt(i);
                String label = skillNode.toString();
                if (!label.startsWith("(") && skillNode.getChildCount() > 0) {
                    DefaultMutableTreeNode endpoint = (DefaultMutableTreeNode) skillNode.getFirstChild();
                    tree.setSelectionPath(new TreePath(endpoint.getPath()));
                    return label.substring(0, label.indexOf("  ("));
                }
            }
            throw new AssertionError("no skill node with endpoints");
        });

        List<ChecklistItem> rows = onEdt(() -> {
            ChecklistTableModel model = (ChecklistTableModel) find(JTable.class, "spidey.checklist").getModel();
            List<ChecklistItem> out = new ArrayList<>();
            for (int i = 0; i < model.getRowCount(); i++) {
                out.add(model.itemAt(i));
            }
            return out;
        });
        assertFalse(rows.isEmpty());
        assertTrue(rows.stream().allMatch(i -> i.skillId().equals(skill)), "only " + skill + ": " + rows);
        assertEquals(1, rows.stream().map(ChecklistItem::endpointKey).distinct().count(), "one endpoint");
    }

    @Test
    @DisplayName("the banner shows the model at work, then what it came back with")
    void bannerShowsWorkThenOutcome() throws Exception {
        FakeSource source = new FakeSource();
        context.selectModel(MODEL);
        onEdt(() -> {
            tab.detail().usePayloadSource(source);
            return null;
        });
        select(0);
        click("spidey.detail.aiPayloads");

        assertEquals(NoticeBanner.Kind.BUSY, bannerKind());
        assertTrue(bannerText().startsWith("Asking fake-model for payloads"), bannerText());
        assertEquals("Thinking…", onEdt(() -> find(JButton.class, "spidey.detail.aiPayloads").getText()));

        source.finish(SpideyContext.AiOutcome.Kind.NOTHING, "fake-model had nothing to add for this endpoint.");
        assertEquals(NoticeBanner.Kind.NOTICE, bannerKind(), "nothing to add must be visible, not grey");
        assertTrue(bannerText().contains("nothing to add"), bannerText());
        assertTrue(onEdt(() -> find(JButton.class, "spidey.detail.aiPayloads").isEnabled()));

        click("spidey.detail.aiPayloads");
        source.finish(SpideyContext.AiOutcome.Kind.PROBLEM, "AI payloads failed: connection refused");
        assertEquals(NoticeBanner.Kind.PROBLEM, bannerKind());
    }

    @Test
    @DisplayName("a result that lands while another item is open says so, and Open goes back to it")
    void resultElsewhereIsAnnounced() throws Exception {
        FakeSource source = new FakeSource();
        context.selectModel(MODEL);
        onEdt(() -> {
            tab.detail().usePayloadSource(source);
            return null;
        });
        String asked = select(0);
        click("spidey.detail.aiPayloads");
        String elsewhere = select(1);
        assertNotEquals(asked, elsewhere);
        assertEquals(NoticeBanner.Kind.BUSY, bannerKind(), "the work in progress follows the tester");
        assertTrue(bannerText().contains("payloads on"), bannerText());

        source.finish(SpideyContext.AiOutcome.Kind.ADDED, "Added 2 AI payloads from fake-model.");
        assertEquals(NoticeBanner.Kind.SUCCESS, bannerKind());
        assertTrue(bannerText().startsWith("AI payloads ready for"), bannerText());

        click("spidey.banner.action");
        assertEquals(asked, selectedId(), "Open must select the item the payloads are for");
        assertEquals("Added 2 AI payloads from fake-model.", bannerText());
    }

    @Test
    @DisplayName("a confirmed item is a finding, and the tab title counts it")
    void confirmedItemIsAFinding() throws Exception {
        assertEquals("Findings", onEdt(() -> tabs().getTitleAt(1)));
        ChecklistItem item = context.result().checklist().getFirst();
        context.setStatus(item.id(), ItemStatus.CONFIRMED);
        flushEdt();

        assertEquals(1, (int) onEdt(() -> find(JTable.class, "spidey.findings").getRowCount()));
        assertEquals("Confirmed", onEdt(() -> find(JTable.class, "spidey.findings").getValueAt(0, 0)));
        assertEquals("Findings (1)", onEdt(() -> tabs().getTitleAt(1)));
    }

    @Test
    @DisplayName("an AI finding is listed under Findings and opens with the model's quote as evidence")
    void aiFindingOpensInFindingsTab() throws Exception {
        ChecklistItem first = context.result().checklist().getFirst();
        String testId = "ai-0badc0de";
        ChecklistItem finding = new ChecklistItem(
                ChecklistItem.idFor(first.endpointKey(), "business-logic", testId), "", first.endpointKey(),
                "business-logic", testId, "Price is taken from the client",
                "The total is computed from the posted price." + com.ffffff.spidey.llm.AiAnalyzer.EVIDENCE_MARKER
                        + "\"price\":19.99",
                3, 0.6, 2, 0.0, ItemStatus.TODO, com.ffffff.spidey.model.Origin.LLM,
                List.of(new com.ffffff.spidey.model.Payload("AI: suggested", "0.01", "generated", true)),
                List.of(), List.of(), "", java.time.Instant.now());
        Path sidecar = dir.resolve("session.json");
        com.ffffff.spidey.persist.SidecarStore.save(sidecar, context.result().templates(),
                List.of(finding), java.time.Instant.now());
        context.setSidecar(sidecar);
        flushEdt();

        assertEquals("Findings (1)", onEdt(() -> tabs().getTitleAt(1)));
        onEdt(() -> {
            tabs().setSelectedIndex(1);
            find(JTable.class, "spidey.findings").setRowSelectionInterval(0, 0);
            return null;
        });
        flushEdt();
        assertEquals("AI", onEdt(() -> find(JTable.class, "spidey.findings").getValueAt(0, 0)));
        assertEquals("Price is taken from the client", text("spidey.detail.title"));
        String evidence = onEdt(() -> find(javax.swing.JTextPane.class, "spidey.detail.evidence").getText());
        assertTrue(evidence.startsWith("Model quoted\t\"price\":19.99"), evidence);
        assertTrue(evidence.contains("Seen in\t"), "the observed request is shown under the evidence: " + evidence);

        onEdt(() -> {
            tabs().setSelectedIndex(0);
            return null;
        });
        flushEdt();
        assertEquals(NOTHING_SELECTED, text("spidey.detail.title"),
                "back on the checklist, the panel shows the checklist's selection, which is none");
    }

    @Test
    @DisplayName("the AI pass's rejections are listed with the validator's reason")
    void rejectionsAreListed() throws Exception {
        FindingsPanel panel = onEdt(FindingsPanel::new);
        var pass = new SpideyContext.AiPassReport("qwen3:30b", java.time.Instant.now(), 13_000, 3,
                List.of(new com.ffffff.spidey.llm.FindingValidator.Rejection(
                        "Debug endpoint exposed", "quoted evidence does not appear in the response")));
        onEdt(() -> {
            panel.refresh(context.result(), pass, null);
            return null;
        });
        String rejected = onEdt(() -> findIn(panel.component(), javax.swing.JTextArea.class,
                "spidey.findings.rejected").getText());
        assertTrue(rejected.contains("Debug endpoint exposed"), rejected);
        assertTrue(rejected.contains("quoted evidence does not appear"), rejected);
        String line = onEdt(() -> findIn(panel.component(), JLabel.class, "spidey.findings.pass").getText());
        assertTrue(line.contains("3 kept, 1 rejected"), line);
    }

    @Test
    @DisplayName("the selected payload is explained: where it goes, the request before and after, what to look for")
    void payloadIsExplained() throws Exception {
        int row = onEdt(() -> {
            ChecklistTableModel model = (ChecklistTableModel) find(JTable.class, "spidey.checklist").getModel();
            for (int i = 0; i < model.getRowCount(); i++) {
                ChecklistItem item = model.itemAt(i);
                if (item.skillId().equals("idor-bola") && item.payloads().stream()
                        .anyMatch(p -> p.value().equals("id+1"))) {
                    return i;
                }
            }
            return -1;
        });
        assertTrue(row >= 0, "the fixture should produce the IDOR swap item");
        select(row);
        onEdt(() -> {
            JList<?> list = find(JList.class, "spidey.detail.payloads");
            for (int i = 0; i < list.getModel().getSize(); i++) {
                if (String.valueOf(list.getModel().getElementAt(i)).endsWith("id+1")) {
                    list.setSelectedIndex(i);
                }
            }
            return null;
        });
        flushEdt();

        String where = onEdt(() -> find(javax.swing.JTextArea.class, "spidey.payload.where").getText());
        assertTrue(where.startsWith("Replaces the path segment"), where);
        assertTrue(where.contains("Sent as: 2"), "id 1 plus one: " + where);
        String change = onEdt(() -> find(javax.swing.JTextPane.class, "spidey.payload.change").getText());
        assertTrue(change.contains("original   GET /api/v2/users/1"), change);
        assertTrue(change.contains("with it    GET /api/v2/users/2"), change);
        String expect = onEdt(() -> find(javax.swing.JTextArea.class, "spidey.payload.expect").getText());
        assertTrue(expect.contains("another user's object"), expect);
        assertTrue(onEdt(() -> find(JButton.class, "spidey.payload.repeater").isEnabled()),
                "a planned request can be opened in Repeater");
    }

    @Test
    @DisplayName("an AI pass with nothing chosen never reaches the model")
    void emptyAiChoiceDoesNotRun() {
        context.selectModel(MODEL);
        List<String> messages = new java.util.concurrent.CopyOnWriteArrayList<>();

        assertEquals(null, context.runAiPass(java.util.Set.of(), messages::add));
        String staticOnly = context.result().templates().stream().filter(t -> t.isStatic())
                .map(com.ffffff.spidey.model.EndpointTemplate::key).findFirst().orElse("no-such-key");
        assertEquals(null, context.runAiPass(java.util.Set.of(staticOnly), messages::add),
                "static files are never candidates, so choosing only them is choosing nothing");
        assertTrue(messages.stream().allMatch(m -> m.startsWith("Nothing chosen")), messages.toString());
    }

    @Test
    @DisplayName("the scope menu item names exactly what it will add")
    void scopeMenuLabel() {
        assertEquals("Add http://127.0.0.1:8088 to scope",
                SpideyTab.scopeMenuLabel(List.of("http://127.0.0.1:8088"), List.of("http://127.0.0.1:8088")));
        assertEquals("http://127.0.0.1:8088 is in scope",
                SpideyTab.scopeMenuLabel(List.of("http://127.0.0.1:8088"), List.of()));
        assertEquals("Add 2 origins to scope",
                SpideyTab.scopeMenuLabel(List.of("http://a", "https://a", "https://b"), List.of("http://a", "https://b")));
        assertEquals("Add to scope", SpideyTab.scopeMenuLabel(List.of(), List.of()));
    }

    @Test
    @DisplayName("marking a payload Works confirms the item; False positive leaves it, and both show on the payload")
    void payloadVerdicts() throws Exception {
        int row = onEdt(() -> {
            ChecklistTableModel model = (ChecklistTableModel) find(JTable.class, "spidey.checklist").getModel();
            for (int i = 0; i < model.getRowCount(); i++) {
                if (model.itemAt(i).payloads().size() >= 2) {
                    return i;
                }
            }
            return -1;
        });
        String id = select(row);
        ChecklistItem item = context.result().checklist().stream().filter(i -> i.id().equals(id)).findFirst().orElseThrow();
        var first = item.payloads().get(0);
        var second = item.payloads().get(1);

        context.markPayload(id, second, com.ffffff.spidey.model.PayloadResult.Verdict.FALSE_POSITIVE);
        flushEdt();
        assertEquals(ItemStatus.TODO, statusOf(id), "one false positive says nothing about the item");

        onEdt(() -> {
            find(JList.class, "spidey.detail.payloads").setSelectedIndex(0);
            return null;
        });
        flushEdt();
        click("spidey.payload.works");
        assertEquals(ItemStatus.CONFIRMED, statusOf(id), "a payload that works confirms the item");
        assertEquals(com.ffffff.spidey.model.PayloadResult.Verdict.WORKS,
                com.ffffff.spidey.model.PayloadResult.lookup(context.payloadResults(id), first).verdict());
        assertTrue(onEdt(() -> find(JLabel.class, "spidey.payload.result").getText()).contains("you marked it confirmed"));
        assertEquals("Findings (1)", onEdt(() -> tabs().getTitleAt(1)), "and puts it in Findings");
    }

    @Test
    @DisplayName("evidence reads in words: labels for where, yes/no for endpoint facts")
    void evidenceWording() {
        assertEquals("Parameter", DetailPanel.evidenceLabel("request-parameter"));
        assertEquals("Response header", DetailPanel.evidenceLabel("response-header"));
        assertEquals("state-changing: yes", DetailPanel.readable("state-changing = true"));
        assertEquals("static asset: no", DetailPanel.readable("static asset = false"));
        assertEquals("/checkout", DetailPanel.readable("/checkout"));
    }

    private ItemStatus statusOf(String id) {
        return context.result().checklist().stream().filter(i -> i.id().equals(id)).findFirst().orElseThrow().status();
    }

    // ------------------------------------------------------------------ helpers

    private javax.swing.JTabbedPane tabs() {
        Deque<Component> todo = new ArrayDeque<>(List.of(tab.component()));
        while (!todo.isEmpty()) {
            Component c = todo.pop();
            if (c instanceof javax.swing.JTabbedPane pane && pane.getTabCount() >= 3) {
                return pane;
            }
            if (c instanceof Container container) {
                todo.addAll(Arrays.asList(container.getComponents()));
            }
        }
        throw new AssertionError("no tabbed pane");
    }

    private static <T extends Component> T findIn(Component root, Class<T> type, String name) {
        Deque<Component> todo = new ArrayDeque<>(List.of(root));
        while (!todo.isEmpty()) {
            Component c = todo.pop();
            if (type.isInstance(c) && name.equals(c.getName())) {
                return type.cast(c);
            }
            if (c instanceof Container container) {
                todo.addAll(Arrays.asList(container.getComponents()));
            }
        }
        throw new AssertionError("no " + name);
    }

    private static final com.ffffff.spidey.llm.LlmModel MODEL = new com.ffffff.spidey.llm.LlmModel(
            "fake-model", com.ffffff.spidey.llm.LlmModel.Backend.OLLAMA, 32_768, false, true, 0);

    /** Stands in for the model: holds the request open until the test finishes it. */
    private final class FakeSource implements DetailPanel.PayloadSource {
        private final List<java.util.function.Consumer<SpideyContext.AiOutcome>> waiting =
                new java.util.concurrent.CopyOnWriteArrayList<>();
        private final java.util.concurrent.CountDownLatch release = new java.util.concurrent.CountDownLatch(1);

        @Override
        public TaskHandle request(ChecklistItem item, java.util.function.Consumer<SpideyContext.AiOutcome> done) {
            waiting.add(done);
            return tasks.submit("fake payloads", item.title(), handle -> release.await());
        }

        void finish(SpideyContext.AiOutcome.Kind kind, String message) throws Exception {
            waiting.removeFirst().accept(new SpideyContext.AiOutcome(kind, message));
            flushEdt();
        }
    }

    private void click(String name) throws Exception {
        onEdt(() -> {
            find(javax.swing.AbstractButton.class, name).doClick();
            return null;
        });
        flushEdt();
    }

    private NoticeBanner.Kind bannerKind() throws Exception {
        return onEdt(() -> find(NoticeBanner.class, "spidey.detail.banner").kind());
    }

    private String bannerText() throws Exception {
        return onEdt(() -> find(NoticeBanner.class, "spidey.detail.banner").text());
    }

    @Test
    @DisplayName("a refresh updates the surface tree in place, re-expanding nothing")
    void treeIsUpdatedInPlace() throws Exception {
        Object hostBefore = onEdt(() -> treeRoot().getFirstChild());
        AtomicInteger expansions = countExpansions();

        analyze(traffic(9));
        analyze(traffic(9));

        assertSame(hostBefore, onEdt(() -> treeRoot().getFirstChild()), "the host node must be kept, not rebuilt");
        // Regression: every refresh used to rebuild the tree and re-expand every open node,
        // one macOS accessibility event each. Live mode doing that several times a second
        // crashed Burp with "Too many nested CFRunLoopRuns".
        assertEquals(0, expansions.get(), "a refresh must not re-expand nodes that were already open");
    }

    @Test
    @DisplayName("a node the tester closed stays closed through a refresh")
    void closedNodeStaysClosed() throws Exception {
        TreePath host = onEdt(() -> {
            TreePath path = new TreePath(((DefaultMutableTreeNode) treeRoot().getFirstChild()).getPath());
            find(JTree.class, "spidey.surfaces").collapsePath(path);
            return path;
        });

        analyze(traffic(9));

        assertFalse(onEdt(() -> find(JTree.class, "spidey.surfaces").isExpanded(host)));
    }

    @Test
    @DisplayName("a refresh that brings many new hosts opens only a bounded number of nodes")
    void newNodesOpenBounded() throws Exception {
        AtomicInteger expansions = countExpansions();
        List<HttpExchange> lots = new ArrayList<>(traffic(6));
        for (int i = 0; i < 120; i++) {
            lots.add(Fixtures.get("/api/items/" + i).host("h" + i + ".example.com").authenticated()
                    .responseType("application/json").responseBody("{\"id\":" + i + "}").build());
        }

        analyze(lots);

        assertTrue(onEdt(() -> treeRoot().getChildCount()) > 100, "every new host is in the tree");
        assertTrue(expansions.get() <= SpideyTab.MAX_AUTO_EXPAND,
                "but only a bounded number are opened: " + expansions.get());
    }

    private DefaultMutableTreeNode treeRoot() {
        return (DefaultMutableTreeNode) find(JTree.class, "spidey.surfaces").getModel().getRoot();
    }

    private AtomicInteger countExpansions() throws Exception {
        AtomicInteger count = new AtomicInteger();
        onEdt(() -> {
            find(JTree.class, "spidey.surfaces").addTreeExpansionListener(new javax.swing.event.TreeExpansionListener() {
                @Override
                public void treeExpanded(javax.swing.event.TreeExpansionEvent event) {
                    count.incrementAndGet();
                }

                @Override
                public void treeCollapsed(javax.swing.event.TreeExpansionEvent event) {
                    // Not counted.
                }
            });
            return null;
        });
        return count;
    }

    /** A small API: users by id, plus the profile and token calls a session makes. */
    private static List<HttpExchange> traffic(int users) {
        List<HttpExchange> out = new ArrayList<>();
        for (int i = 1; i <= users; i++) {
            out.add(Fixtures.get("/api/v2/users/" + i).authenticated()
                    .responseType("application/json")
                    .responseBody("{\"id\":" + i + ",\"email\":\"u" + i + "@example.com\"}").build());
        }
        out.add(Fixtures.get("/api/v2/me").authenticated().responseType("application/json")
                .responseBody("{\"id\":1,\"email\":\"u1@example.com\",\"role\":\"user\"}").build());
        out.add(Fixtures.post("/account/email").form("email=a%40example.com").authenticated().build());
        return out;
    }

    private void analyze(List<HttpExchange> exchanges) throws Exception {
        TaskHandle handle = context.analyzeExchanges(exchanges, message -> {
        });
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(30);
        while (!handle.state().isTerminal()) {
            assertTrue(System.nanoTime() < deadline, "analysis did not finish");
            Thread.sleep(10);
        }
        assertEquals(TaskState.COMPLETED, handle.state(), handle.error());
        flushEdt();
        assertTrue(context.result().checklist().size() > 2, "the fixture should produce a checklist");
    }

    private String select(int row) throws Exception {
        return onEdt(() -> {
            JTable table = find(JTable.class, "spidey.checklist");
            table.setRowSelectionInterval(row, row);
            return ((ChecklistTableModel) table.getModel()).itemAt(row).id();
        });
    }

    private String selectedId() throws Exception {
        return onEdt(() -> {
            JTable table = find(JTable.class, "spidey.checklist");
            ChecklistItem item = ((ChecklistTableModel) table.getModel()).itemAt(table.getSelectedRow());
            return item == null ? null : item.id();
        });
    }

    private String text(String name) throws Exception {
        return onEdt(() -> find(JLabel.class, name).getText());
    }

    private <T extends Component> T find(Class<T> type, String name) {
        Deque<Component> todo = new ArrayDeque<>(List.of(tab.component()));
        while (!todo.isEmpty()) {
            Component c = todo.pop();
            if (type.isInstance(c) && name.equals(c.getName())) {
                return type.cast(c);
            }
            if (c instanceof Container container) {
                todo.addAll(Arrays.asList(container.getComponents()));
            }
        }
        throw new AssertionError("no " + type.getSimpleName() + " named " + name);
    }

    /** Waits until everything already queued on the EDT - including the tab's refresh - ran. */
    private static void flushEdt() throws Exception {
        SwingUtilities.invokeAndWait(() -> {
        });
    }

    private static <T> T onEdt(Callable<T> work) throws Exception {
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
        assertNotNull(work);
        return out.get();
    }
}
