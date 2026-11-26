package com.ffffff.spidey.ui;

import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.llm.LlmModel;
import com.ffffff.spidey.probe.Mode;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Surface;
import com.ffffff.spidey.rules.AnalysisResult;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTree;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;
import javax.swing.tree.TreeSelectionModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Collectors;

/**
 * The spidEy tab: surface tree, ranked checklist, item detail.
 *
 * <p>Laid out around the loop a tester actually performs - pick a surface, work its items,
 * mark them off - rather than around the data model. The tree narrows, the table ranks, the
 * detail panel is where the work happens, and none of the three ever blocks on analysis.
 */
public final class SpideyTab {

    private static final String ALL_SURFACES = "(everything)";

    private final SpideyContext context;

    private final JPanel root = new JPanel(new BorderLayout());
    private final JLabel summary = new JLabel("No analysis yet.");
    private final JLabel backendStatus = new JLabel(" ");
    private final JCheckBox inScopeOnly = new JCheckBox("In-scope only", true);
    private final JCheckBox hideDone = new JCheckBox("Hide done", false);
    private final JCheckBox liveMode = new JCheckBox("Live", false);
    private final JComboBox<String> skillFilter = new JComboBox<>();
    private final JButton analyze = new JButton("Analyze history");
    private final JButton reloadSkills = new JButton("Reload skills");
    private final JButton sidecarButton = new JButton("Sidecar…");
    private final JButton exportReport = new JButton("Report…");
    private final JButton analyzeWithAi = new JButton("Analyze with AI");
    /** Turns and counts while the AI pass runs, so a long pass reads as work, not a hang. */
    private final Look.StatusMark aiSpinner = new Look.StatusMark(16);
    private final JLabel aiElapsed = new Look.Muted("");
    private final javax.swing.Timer aiAnimation = new javax.swing.Timer(70, e -> tickAiSpinner());
    private final JLabel aiScope = new Look.Muted("");
    private long aiStarted;
    private com.ffffff.miner.task.TaskHandle aiPassHandle;
    private final JComboBox<LlmModel> modelPicker = new JComboBox<>();
    private final JButton refreshModels = new JButton("↻");
    private final JComboBox<Mode> modePicker = new JComboBox<>(Mode.values());
    private final JButton runProbes = new JButton("Run safe probes");
    private final JButton killSwitch = new JButton("Stop");
    private final javax.swing.JTabbedPane tabs = new javax.swing.JTabbedPane();
    private final RunsPanel runsPanel;

    private final DefaultMutableTreeNode treeRoot = new DefaultMutableTreeNode("Attack surface");
    private final DefaultTreeModel treeModel = new DefaultTreeModel(treeRoot);
    private final JTree surfaceTree = new JTree(treeModel);

    private final ChecklistTableModel tableModel = new ChecklistTableModel();
    private final JTable table = new JTable(tableModel);
    private final DetailPanel detail;
    private final FindingsPanel findings = new FindingsPanel();
    private JSplitPane checklistSplit;
    private JSplitPane findingsSplit;

    private static final int CHECKLIST_TAB = 0;
    private static final int FINDINGS_TAB = 1;

    /** Endpoint keys the tree selection restricts to, or empty for no restriction. */
    private Set<String> endpointFilter = Set.of();

    /** Guards the one-shot lazy skill load; the listener fires on every re-show. */
    private boolean skillsRequested;

    /**
     * True while a refresh is rebuilding the tree, filter and table.
     *
     * <p>Those rebuilds fire the same selection events a click does. Left unguarded, they
     * cleared the tester's tree filter and blanked the detail panel on every refresh - in
     * live mode, on every new request.
     */
    private boolean refreshing;

    public SpideyTab(SpideyContext context) {
        this.context = context;
        this.detail = new DetailPanel(context);
        this.runsPanel = new RunsPanel(context);
        build();
        wire();
    }

    public Component component() {
        return root;
    }

    DetailPanel detail() {
        return detail;
    }

    FindingsPanel findings() {
        return findings;
    }

    // ------------------------------------------------------------------ construction

    private void build() {
        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        toolbar.add(analyze);
        liveMode.setToolTipText("Follow the proxy: re-map the target as you browse");
        toolbar.add(liveMode);
        toolbar.add(inScopeOnly);
        toolbar.add(reloadSkills);
        toolbar.add(sidecarButton);
        toolbar.add(exportReport);
        toolbar.add(new JLabel("   Mode:"));
        modePicker.setToolTipText("How much spidEy is allowed to send");
        toolbar.add(modePicker);
        toolbar.add(runProbes);
        killSwitch.setToolTipText("Cancel every running spidEy task immediately");
        toolbar.add(killSwitch);
        toolbar.add(new JLabel("   Surface:"));
        toolbar.add(skillFilter);
        toolbar.add(hideDone);

        // The AI controls sit on their own row, separated deliberately. Everything above is
        // deterministic and free; everything here costs a minute of GPU and produces
        // suggestions rather than detections, and the layout should not blur that.
        JPanel aiBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        aiBar.add(new JLabel("Local model:"));
        modelPicker.setPrototypeDisplayValue(null);
        aiBar.add(modelPicker);
        refreshModels.setToolTipText("Re-scan Ollama and LM Studio for models");
        aiBar.add(refreshModels);
        aiBar.add(analyzeWithAi);
        aiSpinner.set(Look.StatusMark.Glyph.SPIN, Look.BLUE);
        aiSpinner.setVisible(false);
        aiElapsed.setVisible(false);
        aiBar.add(aiSpinner);
        aiBar.add(aiElapsed);
        aiScope.setToolTipText("What Analyze with AI will offer to review; change it in the dialog");
        aiBar.add(aiScope);
        aiBar.add(backendStatus);
        backendStatus.setEnabled(false);

        JPanel bars = new JPanel();
        bars.setLayout(new javax.swing.BoxLayout(bars, javax.swing.BoxLayout.Y_AXIS));
        bars.add(toolbar);
        bars.add(aiBar);

        JPanel header = new JPanel(new BorderLayout());
        header.add(bars, BorderLayout.NORTH);
        summary.setBorder(BorderFactory.createEmptyBorder(0, 10, 6, 10));
        header.add(summary, BorderLayout.SOUTH);

        surfaceTree.setRootVisible(true);
        surfaceTree.getSelectionModel().setSelectionMode(TreeSelectionModel.SINGLE_TREE_SELECTION);
        JScrollPane treeScroll = new JScrollPane(surfaceTree);
        treeScroll.setPreferredSize(new Dimension(280, 400));

        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(false);
        table.setName("spidey.checklist");
        surfaceTree.setName("spidey.surfaces");
        table.setFillsViewportHeight(true);
        // Wide enough for NEW, PRB and AI. At 26 px every marker rendered as "...", which in a
        // fresh live session meant an unreadable ellipsis on every single row.
        table.getColumnModel().getColumn(0).setMinWidth(44);
        table.getColumnModel().getColumn(0).setPreferredWidth(44);
        table.getColumnModel().getColumn(0).setMaxWidth(56);
        table.getColumnModel().getColumn(1).setMinWidth(48);
        table.getColumnModel().getColumn(1).setPreferredWidth(52);
        table.getColumnModel().getColumn(2).setPreferredWidth(300);
        table.getColumnModel().getColumn(3).setPreferredWidth(240);
        table.getColumnModel().getColumn(4).setPreferredWidth(110);
        table.getColumnModel().getColumn(5).setPreferredWidth(90);

        checklistSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT,
                new JScrollPane(table), detail.component());
        checklistSplit.setResizeWeight(0.68);

        // One detail panel, moved to whichever tab is showing: a model request started from
        // either tab keeps its progress and its result in the same place.
        findingsSplit = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, findings.component(), new JPanel());
        findingsSplit.setResizeWeight(0.55);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, treeScroll, checklistSplit);
        split.setResizeWeight(0.18);

        JPanel checklistPane = new JPanel(new BorderLayout());
        checklistPane.add(split, BorderLayout.CENTER);

        tabs.addTab("Checklist", checklistPane);
        tabs.addTab("Findings", findingsSplit);
        tabs.setToolTipTextAt(FINDINGS_TAB, "What came back with something: confirmed items, AI findings that"
                + " survived the evidence check, and probe leads");
        tabs.addTab("Activity", runsPanel.component());

        root.add(header, BorderLayout.NORTH);
        root.add(tabs, BorderLayout.CENTER);
    }

    private void wire() {
        analyze.addActionListener(e -> startAnalysis());
        liveMode.addActionListener(e -> {
            if (liveMode.isSelected()) {
                startLive();
            } else {
                context.stopLive();
                summary.setText("Live mode off.");
            }
        });
        inScopeOnly.setToolTipText("Only analyse requests inside Burp's target scope (Target > Scope)."
                + " A new project has an empty scope, so nothing is in it until you add a host.");
        inScopeOnly.addActionListener(e -> {
            // A live session's filter is fixed, so changing it restarts live; then history is
            // re-read with the new setting, picking up what the old filter dropped. Both are
            // passive: nothing is sent to the target.
            if (context.isLive()) {
                context.stopLive();
                startLive();
            }
            if (analyze.isEnabled()) {
                startAnalysis();
            }
        });
        reloadSkills.addActionListener(e -> loadSkills("Reloading skills…"));

        sidecarButton.addActionListener(e -> chooseSidecar());
        exportReport.addActionListener(e -> exportReport());

        modePicker.addActionListener(e -> {
            Object selected = modePicker.getSelectedItem();
            if (selected instanceof Mode chosen) {
                context.setMode(chosen);
                runProbes.setEnabled(chosen.allowsProbes());
                summary.setText(chosen.displayName() + ": " + chosen.description());
            }
        });
        runProbes.setEnabled(false);
        runProbes.addActionListener(e -> startProbes());
        killSwitch.addActionListener(e -> {
            context.cancelEverything();
            summary.setText("Stopped. All spidEy tasks cancelled.");
            runsPanel.refresh();
        });

        refreshModels.addActionListener(e -> reloadModels());
        modelPicker.addActionListener(e -> {
            Object selected = modelPicker.getSelectedItem();
            if (selected instanceof LlmModel model) {
                context.selectModel(model);
            }
        });
        analyzeWithAi.setToolTipText("Choose which hosts and endpoints the local model reviews, then run it");
        analyzeWithAi.addActionListener(e -> chooseAndRunAiPass(false));

        // Right-click in the attack surface: review just that host, skill or endpoint.
        javax.swing.JPopupMenu treeMenu = new javax.swing.JPopupMenu();
        javax.swing.JMenuItem analyzeNode = new javax.swing.JMenuItem("Analyze with AI…");
        analyzeNode.addActionListener(e -> chooseAndRunAiPass(true));
        treeMenu.add(analyzeNode);
        // The same scope the runners enforce, set from where the tester is already looking.
        javax.swing.JMenuItem addScope = new javax.swing.JMenuItem("Add to scope");
        addScope.addActionListener(e -> {
            List<String> added = new ArrayList<>();
            for (String origin : scopeMenuOrigins) {
                if (context.addToScope(origin)) {
                    added.add(origin);
                }
            }
            summary.setText(added.isEmpty()
                    ? "Burp did not accept the scope change. Add it under Target > Scope."
                    : "Added to Burp's target scope: " + String.join(", ", added));
        });
        treeMenu.addSeparator();
        treeMenu.add(addScope);
        surfaceTree.addMouseListener(new java.awt.event.MouseAdapter() {
            @Override
            public void mousePressed(java.awt.event.MouseEvent e) {
                maybeShow(e);
            }

            @Override
            public void mouseReleased(java.awt.event.MouseEvent e) {
                maybeShow(e);
            }

            private void maybeShow(java.awt.event.MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                TreePath path = surfaceTree.getPathForLocation(e.getX(), e.getY());
                if (path != null) {
                    surfaceTree.setSelectionPath(path);
                }
                Set<String> keys = endpointKeysFor(surfaceTree.getSelectionPath());
                analyzeNode.setEnabled(!keys.isEmpty());
                List<String> origins = context.originsOf(keys);
                scopeMenuOrigins = origins.stream().filter(o -> !context.originInScope(o)).toList();
                addScope.setText(scopeMenuLabel(origins, scopeMenuOrigins));
                addScope.setToolTipText(scopeMenuOrigins.size() > 1 ? String.join(", ", scopeMenuOrigins) : null);
                addScope.setEnabled(!scopeMenuOrigins.isEmpty());
                treeMenu.show(surfaceTree, e.getX(), e.getY());
            }
        });
        wireRest();
    }

    /** What the tree's scope item would add, set each time the menu opens. */
    private List<String> scopeMenuOrigins = List.of();

    /**
     * The scope item's label: the exact origin it adds, so the click is the confirmation.
     *
     * @param origins every origin under the node
     * @param missing the ones not yet in scope
     */
    static String scopeMenuLabel(List<String> origins, List<String> missing) {
        if (origins.isEmpty()) {
            return "Add to scope";
        }
        if (missing.isEmpty()) {
            return origins.size() == 1 ? origins.getFirst() + " is in scope"
                    : "All " + origins.size() + " origins are in scope";
        }
        return missing.size() == 1 ? "Add " + missing.getFirst() + " to scope"
                : "Add " + missing.size() + " origins to scope";
    }

    /**
     * Shows what the AI pass would review, lets the tester narrow it, then runs it.
     *
     * @param preferTree start from the Attack surface tree's selection rather than the
     *                   remembered choice - the right-click path
     */
    private void chooseAndRunAiPass(boolean preferTree) {
        if (context.selectedModel() == null) {
            summary.setText("Pick a local model first.");
            return;
        }
        List<EndpointTemplate> candidates = context.aiCandidates();
        if (candidates.isEmpty()) {
            summary.setText("Run an analysis before asking the model to review it.");
            return;
        }
        AiScopePanel chooser = new AiScopePanel(candidates, context.aiScope(),
                endpointKeysFor(surfaceTree.getSelectionPath()), preferTree);
        Object[] options = {"Analyze selected", "Cancel"};
        int choice = javax.swing.JOptionPane.showOptionDialog(root, chooser.component(),
                "Analyze with AI - choose what the model reviews", javax.swing.JOptionPane.DEFAULT_OPTION,
                javax.swing.JOptionPane.PLAIN_MESSAGE, null, options, options[0]);
        if (choice != 0) {
            return;
        }
        context.setAiScope(chooser.rememberedScope());
        updateAiScopeLabel();
        Set<String> keys = chooser.selectedKeys();
        if (keys.isEmpty()) {
            summary.setText("Nothing chosen for the AI pass, so it did not run.");
            return;
        }
        runAiPass(keys);
    }

    private void runAiPass(Set<String> keys) {
        analyzeWithAi.setEnabled(false);
        startAiSpinner();
        var handle = context.runAiPass(keys, message -> SwingUtilities.invokeLater(() -> {
            summary.setText(message);
            if (message.startsWith("AI pass:") || message.startsWith("Refusing")
                    || message.startsWith("Pick") || message.startsWith("Run an analysis")) {
                analyzeWithAi.setEnabled(true);
                stopAiSpinner();
            }
        }));
        if (handle == null) {
            analyzeWithAi.setEnabled(true);
            stopAiSpinner();
        } else {
            aiPassHandle = handle;
        }
    }

    /** "AI scope: 23 of 86 endpoints" next to the button, so a narrowed scope is never a surprise. */
    private void updateAiScopeLabel() {
        List<EndpointTemplate> candidates = context.aiCandidates();
        long included = candidates.stream().filter(context.aiScope()::includes).count();
        aiScope.setText(candidates.isEmpty() ? ""
                : included == candidates.size() ? "AI scope: all " + candidates.size() + " endpoints"
                : "AI scope: " + included + " of " + candidates.size() + " endpoints");
    }

    private void wireRest() {

        skillFilter.addActionListener(e -> {
            if (!refreshing) {
                refreshTable();
            }
        });
        hideDone.addActionListener(e -> refreshTable());

        surfaceTree.addTreeSelectionListener(e -> {
            if (refreshing) {
                return;
            }
            TreePath path = surfaceTree.getSelectionPath();
            endpointFilter = endpointKeysFor(path);
            // A click under a skill means that skill: the Surface picker follows, so the one
            // filter on screen is the one applied, and "cors > POST /checkout" shows cors.
            String skill = skillFor(path);
            boolean outer = refreshing;
            refreshing = true;
            try {
                skillFilter.setSelectedItem(skill == null ? ALL_SURFACES : skill);
                if (skill != null && !skill.equals(skillFilter.getSelectedItem())) {
                    skillFilter.setSelectedItem(ALL_SURFACES);
                }
            } finally {
                refreshing = outer;
            }
            refreshTable();
        });
        detail.setOnOpenItem(this::openItem);

        findings.table().getSelectionModel().addListSelectionListener(e -> {
            if (!refreshing && !e.getValueIsAdjusting() && tabs.getSelectedIndex() == FINDINGS_TAB) {
                detail.show(findings.selected());
            }
        });
        tabs.addChangeListener(e -> onTabChanged());

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!refreshing && !e.getValueIsAdjusting()) {
                ChecklistItem selected = tableModel.itemAt(table.getSelectedRow());
                detail.show(selected);
                // NEW works like unread mail: opening an item marks its surface seen.
                if (selected != null && context.markSeen(selected.surfaceId())) {
                    tableModel.setNewSurfaces(context.newSurfaceIds());
                    tableModel.fireTableRowsUpdated(0, Math.max(0, tableModel.getRowCount() - 1));
                }
            }
        });

        context.setOnChange(this::refreshAll);

        // Load the skill pack the first time the tab is actually displayed, rather than at
        // extension load. Burp blocks while an extension initialises, and reading the jar
        // plus the user's skills directory is real I/O on a path the user may never open.
        root.addAncestorListener(new javax.swing.event.AncestorListener() {
            @Override
            public void ancestorAdded(javax.swing.event.AncestorEvent event) {
                if (!skillsRequested) {
                    skillsRequested = true;
                    loadSkills("Loading skills…");
                    reloadModels();
                }
            }

            @Override
            public void ancestorRemoved(javax.swing.event.AncestorEvent event) {
                // Nothing to do; the pack stays loaded.
            }

            @Override
            public void ancestorMoved(javax.swing.event.AncestorEvent event) {
                // Nothing to do.
            }
        });
    }

    /**
     * Re-scans both backends for models, off the EDT.
     *
     * <p>Off the EDT because a backend that is not running costs a connection timeout, and
     * doing that on the event thread freezes Burp for the duration.
     */
    private void reloadModels() {
        refreshModels.setEnabled(false);
        new Thread(() -> {
            List<LlmModel> models = context.availableModels();
            String status = context.backendStatus();
            SwingUtilities.invokeLater(() -> {
                LlmModel previous = context.selectedModel();
                modelPicker.removeAllItems();
                for (LlmModel model : models) {
                    modelPicker.addItem(model);
                }
                if (previous != null && models.contains(previous)) {
                    modelPicker.setSelectedItem(previous);
                } else if (!models.isEmpty()) {
                    modelPicker.setSelectedIndex(0);
                    context.selectModel(models.get(0));
                }
                backendStatus.setText("  " + status);
                analyzeWithAi.setEnabled(!models.isEmpty());
                refreshModels.setEnabled(true);
            });
        }, "spidey-model-scan").start();
    }

    /**
     * Compiles the skill pack on the shared task pool.
     *
     * <p>On the pool rather than a bare thread so it is visible in the Tasks tab, cancellable,
     * and shut down with everything else when the extension unloads - an extension that leaks
     * a thread writing files after teardown is a genuine nuisance, not a tidiness point.
     */
    private void loadSkills(String message) {
        reloadSkills.setEnabled(false);
        summary.setText(message);
        context.loadSkillsAsync(count -> SwingUtilities.invokeLater(() -> {
            reloadSkills.setEnabled(true);
            summary.setText(count + " skills loaded. Press \"Analyze history\" to map the target.");
        }));
    }

    // ------------------------------------------------------------------ actions

    private void startLive() {
        context.startLive(inScopeOnly.isSelected(),
                message -> SwingUtilities.invokeLater(() -> summary.setText(message)));
        if (!context.isLive()) {
            liveMode.setSelected(false);
        }
    }

    private void startAnalysis() {
        analyze.setEnabled(false);
        summary.setText("Reading Burp history…");
        context.analyzeHistory(inScopeOnly.isSelected(),
                message -> SwingUtilities.invokeLater(() -> {
                    summary.setText(message);
                    analyze.setEnabled(true);
                }));
    }

    /**
     * Runs the probe plan, after showing exactly what it will send.
     *
     * <p>The preview is not a formality. It is the difference between a tool a tester can hand
     * to a client's change board and one they cannot.
     */
    private void startProbes() {
        String preview = context.previewProbes();
        int choice = javax.swing.JOptionPane.showConfirmDialog(root,
                buildPreviewPane(preview),
                "spidEy is about to send these requests",
                javax.swing.JOptionPane.OK_CANCEL_OPTION,
                javax.swing.JOptionPane.QUESTION_MESSAGE);
        if (choice != javax.swing.JOptionPane.OK_OPTION) {
            return;
        }
        runProbes.setEnabled(false);
        var handle = context.runProbes(message -> SwingUtilities.invokeLater(() -> {
            summary.setText(message);
            if (message.startsWith("Probes:") || message.startsWith("Mode is")
                    || message.startsWith("Run an analysis")) {
                runProbes.setEnabled(context.mode().allowsProbes());
                runsPanel.refresh();
            }
        }));
        if (handle == null) {
            runProbes.setEnabled(context.mode().allowsProbes());
        }
    }

    static Component buildPreviewPane(String text) {
        javax.swing.JTextArea area = new javax.swing.JTextArea(text, 20, 90);
        area.setEditable(false);
        area.setCaretPosition(0);
        return new JScrollPane(area);
    }

    private void exportReport() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export spidEy report");
        chooser.setSelectedFile(new java.io.File("spidey-report.md"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        java.nio.file.Path target = chooser.getSelectedFile().toPath();
        try {
            String hosts = context.result().templates().stream()
                    .map(com.ffffff.spidey.model.EndpointTemplate::host)
                    .distinct().limit(5)
                    .collect(java.util.stream.Collectors.joining(", "));
            java.nio.file.Files.writeString(target,
                    com.ffffff.spidey.report.MarkdownReport.render(
                            context.result(), java.time.Instant.now(), hosts));
            summary.setText("Report written to " + target);
        } catch (java.io.IOException e) {
            summary.setText("Could not write " + target + ": " + e.getMessage());
        }
    }

    private void chooseSidecar() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("spidEy checklist file");
        chooser.setSelectedFile(new java.io.File("spidey-checklist.json"));
        if (context.sidecar() != null) {
            chooser.setSelectedFile(context.sidecar().toFile());
        }
        if (chooser.showSaveDialog(root) == JFileChooser.APPROVE_OPTION) {
            Path chosen = chooser.getSelectedFile().toPath();
            context.setSidecar(chosen);
            context.autosave();
            summary.setText("Checklist saved to " + chosen);
        }
    }

    // ------------------------------------------------------------------ rendering

    /** Rebuilds everything from the current result. Always called on the EDT. */
    private void refreshAll() {
        AnalysisResult result = context.result();
        String keepItem = selectedItemId();
        String keepFinding = findings.selectedId();
        boolean outer = refreshing;
        refreshing = true;
        try {
            rebuildTree(result);
            rebuildSkillFilter(result);
            findings.refresh(result, context.lastAiPass(), keepFinding);
        } finally {
            refreshing = outer;
        }
        updateFindingsTitle();
        updateAiScopeLabel();
        if (tabs.getSelectedIndex() == FINDINGS_TAB) {
            detail.show(findings.selected());
        }
        refreshTable(keepItem);
        runsPanel.refresh();
        if (modePicker.getSelectedItem() != context.mode()) {
            modePicker.setSelectedItem(context.mode());
        }
        String text = context.summary(result, -1).replace("-1 exchanges  ->  ", "");
        if (context.isLive() && !context.liveStatus().isBlank()) {
            text = context.liveStatus();
        }
        summary.setText(text);
    }

    /**
     * Groups endpoints under the surfaces found on them, host by host.
     *
     * <p>Endpoints carrying no recognised surface are collected under one node rather than
     * omitted: a tester needs to be able to see what spidEy looked at and found nothing in,
     * because that is where a missing skill shows up.
     */
    private void rebuildTree(AnalysisResult result) {
        String selectedNode = nodeId(surfaceTree.getSelectionPath());
        boolean firstBuild = treeRoot.getChildCount() == 0;

        Map<String, List<Surface>> surfacesByEndpoint = result.surfaces().stream()
                .collect(Collectors.groupingBy(Surface::endpointKey));

        Map<String, Map<String, List<EndpointTemplate>>> byHostThenSkill = new TreeMap<>();
        for (EndpointTemplate template : result.templates()) {
            List<Surface> surfaces = surfacesByEndpoint.get(template.key());
            Map<String, List<EndpointTemplate>> forHost =
                    byHostThenSkill.computeIfAbsent(template.host(), h -> new TreeMap<>());
            if (surfaces == null || surfaces.isEmpty()) {
                forHost.computeIfAbsent(template.isStatic() ? "(static)" : "(nothing found)",
                        s -> new ArrayList<>()).add(template);
            } else {
                for (Surface surface : surfaces) {
                    forHost.computeIfAbsent(surface.skillId(), s -> new ArrayList<>()).add(template);
                }
            }
        }

        List<Want> hosts = new ArrayList<>();
        for (var hostEntry : byHostThenSkill.entrySet()) {
            String hostId = hostEntry.getKey();
            Set<String> hostKeys = hostEntry.getValue().values().stream()
                    .flatMap(List::stream).map(EndpointTemplate::key).collect(Collectors.toSet());
            List<Want> skills = new ArrayList<>();
            for (var skillEntry : hostEntry.getValue().entrySet()) {
                String skillId = hostId + "\u0000" + skillEntry.getKey();
                // The "(static)" and "(nothing found)" groups are not skills.
                String skill = skillEntry.getKey().startsWith("(") ? null : skillEntry.getKey();
                List<Want> endpoints = new ArrayList<>();
                for (EndpointTemplate template : skillEntry.getValue()) {
                    endpoints.add(new Want(new Node(template.label(), Set.of(template.key()),
                            skillId + "\u0000" + template.key(), skill), List.of()));
                }
                skills.add(new Want(new Node(skillEntry.getKey() + "  (" + skillEntry.getValue().size() + ")",
                        skillEntry.getValue().stream().map(EndpointTemplate::key).collect(Collectors.toSet()),
                        skillId, skill), endpoints));
            }
            hosts.add(new Want(new Node(hostEntry.getKey(), hostKeys, hostId, null), skills));
        }

        // The tree is updated in place, never rebuilt. A rebuild collapses every node and
        // re-expanding them fires one accessibility event per node into macOS; with live mode
        // refreshing several times a second that flood crashed Burp ("Too many nested
        // CFRunLoopRuns"). In place, a node the tester opened or closed simply stays so.
        List<DefaultMutableTreeNode> added = new ArrayList<>();
        sync(treeRoot, hosts, added);
        surfaceTree.expandPath(new TreePath(treeRoot));
        int budget = MAX_AUTO_EXPAND;
        if (firstBuild) {
            for (int i = 0; i < surfaceTree.getRowCount() && i < budget; i++) {
                surfaceTree.expandRow(i);
            }
        } else {
            // Open what is new so it is seen - unless it sits under a node the tester closed -
            // and only a bounded number per refresh.
            for (DefaultMutableTreeNode subtree : added) {
                var nodes = subtree.breadthFirstEnumeration();
                while (budget > 0 && nodes.hasMoreElements()) {
                    if (nodes.nextElement() instanceof DefaultMutableTreeNode node && !node.isLeaf()
                            && surfaceTree.isExpanded(new TreePath(
                                    ((DefaultMutableTreeNode) node.getParent()).getPath()))) {
                        surfaceTree.expandPath(new TreePath(node.getPath()));
                        budget--;
                    }
                }
            }
        }

        // Keep the tree filter the tester chose. Its endpoint set may have grown (a skill
        // found on a new endpoint), so it is re-read from the rebuilt node.
        DefaultMutableTreeNode reselect = selectedNode == null ? null : findNode(selectedNode);
        if (reselect != null) {
            surfaceTree.setSelectionPath(new TreePath(reselect.getPath()));
            endpointFilter = ((Node) reselect.getUserObject()).endpointKeys();
        } else {
            surfaceTree.clearSelection();
            endpointFilter = Set.of();
        }
    }

    private static String nodeId(TreePath path) {
        if (path != null && path.getLastPathComponent() instanceof DefaultMutableTreeNode node
                && node.getUserObject() instanceof Node value) {
            return value.id();
        }
        return null;
    }

    /** How many tree nodes one refresh may open by itself. Each one is an accessibility event. */
    static final int MAX_AUTO_EXPAND = 40;

    /** One node the tree should have, with the children it should have under it. */
    private record Want(Node node, List<Want> children) {
    }

    /**
     * Makes {@code parent}'s children match {@code wants}, keeping every node that is still
     * wanted - and with it whether the tester had it open - and firing model events only for
     * what changed. New subtrees are inserted whole and reported in {@code added}.
     */
    private void sync(DefaultMutableTreeNode parent, List<Want> wants, List<DefaultMutableTreeNode> added) {
        Set<String> wanted = new java.util.HashSet<>();
        wants.forEach(w -> wanted.add(w.node().id()));
        for (int i = parent.getChildCount() - 1; i >= 0; i--) {
            DefaultMutableTreeNode child = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (!(child.getUserObject() instanceof Node value) || !wanted.contains(value.id())) {
                treeModel.removeNodeFromParent(child);
            }
        }
        for (int i = 0; i < wants.size(); i++) {
            Want want = wants.get(i);
            DefaultMutableTreeNode at = i < parent.getChildCount()
                    ? (DefaultMutableTreeNode) parent.getChildAt(i) : null;
            if (at == null || !want.node().id().equals(nodeId(at))) {
                DefaultMutableTreeNode moved = childWithId(parent, want.node().id(), i + 1);
                if (moved == null) {
                    DefaultMutableTreeNode fresh = build(want);
                    treeModel.insertNodeInto(fresh, parent, i);
                    added.add(fresh);
                    continue;
                }
                boolean open = surfaceTree.isExpanded(new TreePath(moved.getPath()));
                treeModel.removeNodeFromParent(moved);
                treeModel.insertNodeInto(moved, parent, i);
                if (open) {
                    surfaceTree.expandPath(new TreePath(moved.getPath()));
                }
                at = moved;
            }
            if (!want.node().equals(at.getUserObject())) {
                at.setUserObject(want.node());
                treeModel.nodeChanged(at);
            }
            sync(at, want.children(), added);
        }
    }

    private static DefaultMutableTreeNode build(Want want) {
        DefaultMutableTreeNode node = new DefaultMutableTreeNode(want.node());
        want.children().forEach(child -> node.add(build(child)));
        return node;
    }

    private static String nodeId(DefaultMutableTreeNode node) {
        return node.getUserObject() instanceof Node value ? value.id() : null;
    }

    private static DefaultMutableTreeNode childWithId(DefaultMutableTreeNode parent, String id, int from) {
        for (int i = from; i < parent.getChildCount(); i++) {
            DefaultMutableTreeNode child = (DefaultMutableTreeNode) parent.getChildAt(i);
            if (id.equals(nodeId(child))) {
                return child;
            }
        }
        return null;
    }

    private DefaultMutableTreeNode findNode(String id) {
        var nodes = treeRoot.depthFirstEnumeration();
        while (nodes.hasMoreElements()) {
            if (nodes.nextElement() instanceof DefaultMutableTreeNode node
                    && node.getUserObject() instanceof Node value && value.id().equals(id)) {
                return node;
            }
        }
        return null;
    }

    private void rebuildSkillFilter(AnalysisResult result) {
        Object selected = skillFilter.getSelectedItem();
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (ChecklistItem item : result.checklist()) {
            counts.merge(item.skillId(), 1, Integer::sum);
        }
        skillFilter.removeAllItems();
        skillFilter.addItem(ALL_SURFACES);
        counts.keySet().stream().sorted().forEach(skillFilter::addItem);
        if (selected != null) {
            skillFilter.setSelectedItem(selected);
        }
        if (skillFilter.getSelectedIndex() < 0) {
            skillFilter.setSelectedIndex(0);
        }
    }

    private String selectedItemId() {
        ChecklistItem selected = tableModel.itemAt(table.getSelectedRow());
        return selected == null ? null : selected.id();
    }

    private void refreshTable() {
        refreshTable(selectedItemId());
    }

    /** Re-filters the table, keeping {@code keepId} selected and shown if it is still visible. */
    private void refreshTable(String keepId) {
        AnalysisResult result = context.result();
        Object skill = skillFilter.getSelectedItem();

        List<ChecklistItem> visible = new ArrayList<>();
        for (ChecklistItem item : result.checklist()) {
            if (!endpointFilter.isEmpty() && !endpointFilter.contains(item.endpointKey())) {
                continue;
            }
            if (skill != null && !ALL_SURFACES.equals(skill) && !skill.equals(item.skillId())) {
                continue;
            }
            if (hideDone.isSelected() && item.status().isClosed()) {
                continue;
            }
            visible.add(item);
        }

        // Keep the tester's place across a refresh - their own edit, a live update, an AI
        // result. The row events this fires are not clicks, so the listener sits them out.
        ChecklistItem kept = null;
        boolean outer = refreshing;
        refreshing = true;
        try {
            tableModel.setNewSurfaces(context.newSurfaceIds());
            tableModel.setRows(visible, result.templatesByKey());
            if (keepId != null) {
                for (int i = 0; i < visible.size(); i++) {
                    if (visible.get(i).id().equals(keepId)) {
                        table.setRowSelectionInterval(i, i);
                        kept = visible.get(i);
                        break;
                    }
                }
            }
        } finally {
            refreshing = outer;
        }
        if (tabs.getSelectedIndex() == CHECKLIST_TAB) {
            detail.show(kept);
        }
    }

    private static String skillFor(TreePath path) {
        if (path != null && path.getLastPathComponent() instanceof DefaultMutableTreeNode node
                && node.getUserObject() instanceof Node value) {
            return value.skill();
        }
        return null;
    }

    /**
     * Selects an item by id - the banner's "Open". If the current filters hide it, they are
     * cleared first: the tester asked to see that item, not to keep a filter.
     */
    private void openItem(String itemId) {
        if (tabs.getSelectedIndex() == FINDINGS_TAB && findings.contains(itemId)) {
            findings.select(itemId);
            return;
        }
        if (tabs.getSelectedIndex() != CHECKLIST_TAB) {
            tabs.setSelectedIndex(CHECKLIST_TAB);
        }
        if (rowOf(itemId) < 0) {
            boolean outer = refreshing;
            refreshing = true;
            try {
                surfaceTree.clearSelection();
                endpointFilter = Set.of();
                skillFilter.setSelectedItem(ALL_SURFACES);
                hideDone.setSelected(false);
            } finally {
                refreshing = outer;
            }
            refreshTable(itemId);
        }
        int row = rowOf(itemId);
        if (row >= 0) {
            table.setRowSelectionInterval(row, row);
            table.scrollRectToVisible(table.getCellRect(row, 0, true));
        }
    }

    /** Moves the detail panel to the tab now showing, and shows that tab's selection. */
    private void onTabChanged() {
        int index = tabs.getSelectedIndex();
        if (index == FINDINGS_TAB) {
            if (findingsSplit.getRightComponent() != detail.component()) {
                findingsSplit.setRightComponent(detail.component());
            }
            detail.show(findings.selected());
        } else if (index == CHECKLIST_TAB) {
            if (checklistSplit.getRightComponent() != detail.component()) {
                checklistSplit.setRightComponent(detail.component());
            }
            detail.show(tableModel.itemAt(table.getSelectedRow()));
        }
    }

    private void updateFindingsTitle() {
        int count = findings.count();
        tabs.setTitleAt(FINDINGS_TAB, count == 0 ? "Findings" : "Findings (" + count + ")");
    }

    private int rowOf(String itemId) {
        for (int i = 0; i < tableModel.getRowCount(); i++) {
            ChecklistItem item = tableModel.itemAt(i);
            if (item != null && item.id().equals(itemId)) {
                return i;
            }
        }
        return -1;
    }

    private void startAiSpinner() {
        aiStarted = System.nanoTime();
        aiSpinner.setVisible(true);
        aiElapsed.setVisible(true);
        aiElapsed.setText("0 s");
        aiAnimation.start();
    }

    private void stopAiSpinner() {
        aiAnimation.stop();
        aiSpinner.setVisible(false);
        aiElapsed.setVisible(false);
        aiPassHandle = null;
    }

    private void tickAiSpinner() {
        // Also catches a pass that ended without a final message - cancelled from Activity,
        // or failed - so the spinner can never keep turning over nothing.
        if (aiPassHandle != null && aiPassHandle.state().isTerminal()) {
            analyzeWithAi.setEnabled(true);
            stopAiSpinner();
            return;
        }
        aiSpinner.step();
        long seconds = (System.nanoTime() - aiStarted) / 1_000_000_000L;
        aiElapsed.setText(seconds < 60 ? seconds + " s" : seconds / 60 + " min " + seconds % 60 + " s");
    }

    private Set<String> endpointKeysFor(TreePath path) {
        if (path == null) {
            return Set.of();
        }
        Object last = path.getLastPathComponent();
        if (last instanceof DefaultMutableTreeNode node && node.getUserObject() instanceof Node value) {
            return value.endpointKeys();
        }
        return Set.of();
    }

    /**
     * A tree node that remembers which endpoints it stands for.
     *
     * <p>{@code id} is stable across rebuilds (host, skill, endpoint key - not the label, whose
     * count changes), which is what lets a refresh put the tester's selection back.
     */
    private record Node(String label, Set<String> endpointKeys, String id, String skill) {

        @Override
        public String toString() {
            return label;
        }
    }
}
