package com.ffffff.miner.ui.findings;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.store.FindingsStore;
import com.ffffff.miner.ui.common.EdtBatcher;
import com.ffffff.miner.ui.export.FindingsExporter;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

/** The Findings tab: filterable table, evidence list, and request/response viewers. */
public final class FindingsPanel {

    private final JPanel root = new JPanel(new BorderLayout());
    private final FindingsTableModel model = new FindingsTableModel();
    private final JTable table = new JTable(model);
    private final TableRowSorter<FindingsTableModel> sorter = new TableRowSorter<>(model);

    private final JComboBox<String> severityFilter =
            new JComboBox<>(new String[]{"All severities", "High", "Medium", "Low", "Information"});
    private final JComboBox<String> typeFilter = new JComboBox<>();
    private final JTextField textFilter = new JTextField(20);
    private final JCheckBox showFalsePositives = new JCheckBox("Show false positives", false);
    private final JLabel counts = new JLabel();

    private final JTextArea evidenceView = new JTextArea();
    private final RawEditor requestView;
    private final RawEditor responseView;

    private final MontoyaApi api;
    private final FindingsStore store;
    private final MinerLog.Tagged log;
    private final EdtBatcher<Finding> additions;

    public FindingsPanel(MontoyaApi api, FindingsStore store, MinerLog.Tagged log) {
        this.api = api;
        this.store = store;
        this.log = log;

        this.requestView = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);
        this.responseView = api.userInterface().createRawEditor(EditorOptions.READ_ONLY);

        typeFilter.addItem("All types");
        for (FindingType t : FindingType.values()) {
            typeFilter.addItem(t.title());
        }

        configureTable();

        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(table), detailPane());
        split.setResizeWeight(0.55);
        split.setDividerLocation(340);

        root.add(toolbar(), BorderLayout.NORTH);
        root.add(split, BorderLayout.CENTER);

        model.setAll(store.all());
        refreshCounts();

        this.additions = new EdtBatcher<>(150, 10_000, batch -> {
            model.addAll(batch);
            refreshCounts();
        });

        store.addListener(new FindingsStore.Listener() {
            @Override
            public void onAdded(Finding finding) {
                additions.add(finding);
            }

            @Override
            public void onUpdated(Finding finding) {
                SwingUtilities.invokeLater(() -> {
                    model.update(finding);
                    refreshCounts();
                });
            }
        });
    }

    public JPanel component() {
        return root;
    }

    private void configureTable() {
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setFillsViewportHeight(true);

        int[] widths = {90, 90, 220, 200, 420, 80, 60, 150};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }

        table.setDefaultRenderer(Object.class, new CellRenderer());
        table.setDefaultRenderer(Integer.class, new CellRenderer());
        table.setDefaultRenderer(Severity.class, new CellRenderer());
        table.setDefaultRenderer(Instant.class, new CellRenderer());

        table.getSelectionModel().addListSelectionListener(e -> {
            if (!e.getValueIsAdjusting()) {
                showSelected();
            }
        });

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                maybePopup(e);
            }

            @Override
            public void mouseReleased(MouseEvent e) {
                maybePopup(e);
            }

            private void maybePopup(MouseEvent e) {
                if (!e.isPopupTrigger()) {
                    return;
                }
                int row = table.rowAtPoint(e.getPoint());
                if (row >= 0) {
                    table.setRowSelectionInterval(row, row);
                    contextMenu().show(table, e.getX(), e.getY());
                }
            }
        });

        // Sort by severity, most severe first. Severity's ordinal order is HIGH first,
        // so plain ascending is what we want.
        sorter.setSortKeys(List.of(
                new javax.swing.RowSorter.SortKey(FindingsTableModel.COL_SEVERITY,
                        javax.swing.SortOrder.ASCENDING)));
    }

    private JComponent detailPane() {
        evidenceView.setEditable(false);
        evidenceView.setLineWrap(true);
        evidenceView.setWrapStyleWord(true);

        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab("Evidence", new JScrollPane(evidenceView));
        tabs.addTab("Request", requestView.uiComponent());
        tabs.addTab("Response", responseView.uiComponent());
        return tabs;
    }

    private JPanel toolbar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        bar.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));

        severityFilter.addActionListener(e -> applyFilter());
        bar.add(severityFilter);

        typeFilter.addActionListener(e -> applyFilter());
        bar.add(typeFilter);

        bar.add(new JLabel("Search:"));
        textFilter.setToolTipText("Matches host, path, type and evidence values");
        textFilter.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                applyFilter();
            }

            public void removeUpdate(DocumentEvent e) {
                applyFilter();
            }

            public void changedUpdate(DocumentEvent e) {
                applyFilter();
            }
        });
        bar.add(textFilter);

        showFalsePositives.addActionListener(e -> applyFilter());
        bar.add(showFalsePositives);

        JButton export = new JButton("Export…");
        export.setToolTipText("Exports the findings currently shown by the filters");
        export.addActionListener(e -> {
            JPopupMenu formats = new JPopupMenu();
            for (FindingsExporter.Format format : FindingsExporter.Format.values()) {
                JMenuItem item = new JMenuItem(format.name());
                item.addActionListener(a -> exportVisible(format));
                formats.add(item);
            }
            formats.show(export, 0, export.getHeight());
        });
        bar.add(export);

        JButton clear = new JButton("Clear all");
        clear.setToolTipText("Deletes every finding, from memory and from disk");
        clear.addActionListener(e -> {
            int answer = JOptionPane.showConfirmDialog(root,
                    "Delete all " + model.getRowCount() + " findings? This also clears them from disk.",
                    "Clear findings", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (answer == JOptionPane.OK_OPTION) {
                store.clear();
                model.clear();
                clearDetail();
                refreshCounts();
            }
        });
        bar.add(clear);

        bar.add(Box.createHorizontalStrut(12));
        bar.add(counts);
        return bar;
    }

    private JPopupMenu contextMenu() {
        JPopupMenu menu = new JPopupMenu();
        Finding selected = selectedFinding();

        JMenuItem repeater = new JMenuItem("Send to Repeater");
        repeater.setEnabled(selected != null && selected.ref().live().isPresent());
        repeater.addActionListener(e -> {
            Finding f = selectedFinding();
            if (f == null) {
                return;
            }
            f.ref().live().ifPresent(rr -> {
                try {
                    api.repeater().sendToRepeater(rr.request(), "AM: " + f.type().title());
                } catch (RuntimeException ex) {
                    log.warn("could not send to Repeater", ex);
                }
            });
        });
        if (selected != null && selected.ref().live().isEmpty()) {
            // Findings reloaded from disk have bytes but no Burp object.
            repeater.setToolTipText("Only available for findings from the current session");
        }
        menu.add(repeater);

        JMenuItem copyUrl = new JMenuItem("Copy URL");
        copyUrl.addActionListener(e -> {
            Finding f = selectedFinding();
            if (f != null) {
                Toolkit.getDefaultToolkit().getSystemClipboard()
                        .setContents(new StringSelection(f.url()), null);
            }
        });
        menu.add(copyUrl);

        JMenuItem copyEvidence = new JMenuItem("Copy evidence");
        copyEvidence.addActionListener(e -> {
            Finding f = selectedFinding();
            if (f != null) {
                String text = String.join("\n", f.evidence().stream().map(Evidence::value).toList());
                Toolkit.getDefaultToolkit().getSystemClipboard()
                        .setContents(new StringSelection(text), null);
            }
        });
        menu.add(copyEvidence);

        menu.addSeparator();

        boolean isFp = selected != null && selected.isFalsePositive();
        JMenuItem markFp = new JMenuItem(isFp ? "Unmark false positive" : "Mark as false positive");
        markFp.addActionListener(e -> {
            Finding f = selectedFinding();
            if (f != null) {
                f.setFalsePositive(!f.isFalsePositive());
                model.update(f);
                applyFilter();
            }
        });
        menu.add(markFp);
        return menu;
    }

    /** Exports exactly what the filters are currently showing, in the current sort order. */
    private void exportVisible(FindingsExporter.Format format) {
        List<Finding> visible = new java.util.ArrayList<>(table.getRowCount());
        for (int viewRow = 0; viewRow < table.getRowCount(); viewRow++) {
            visible.add(model.at(table.convertRowIndexToModel(viewRow)));
        }
        if (visible.isEmpty()) {
            JOptionPane.showMessageDialog(root, "There is nothing to export.",
                    "Export", JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new java.io.File(
                "ffffffminer-findings." + format.extension()));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path target = chooser.getSelectedFile().toPath();

        // Off the EDT: a large export should not freeze Burp.
        Thread worker = new Thread(() -> {
            try {
                FindingsExporter.export(format, target, visible);
                log.info("exported " + visible.size() + " finding(s) to " + target);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(root,
                        "Exported " + visible.size() + " findings to\n" + target,
                        "Export complete", JOptionPane.INFORMATION_MESSAGE));
            } catch (Exception ex) {
                log.error("export failed", ex);
                SwingUtilities.invokeLater(() -> JOptionPane.showMessageDialog(root,
                        "Export failed: " + ex.getMessage(),
                        "Export", JOptionPane.ERROR_MESSAGE));
            }
        }, "ffffffminer-export");
        worker.setDaemon(true);
        worker.start();
    }

    private Finding selectedFinding() {
        int viewRow = table.getSelectedRow();
        if (viewRow < 0) {
            return null;
        }
        return model.at(table.convertRowIndexToModel(viewRow));
    }

    private void applyFilter() {
        String severity = (String) severityFilter.getSelectedItem();
        String type = (String) typeFilter.getSelectedItem();
        String text = textFilter.getText().trim().toLowerCase(Locale.ROOT);
        boolean includeFp = showFalsePositives.isSelected();

        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends FindingsTableModel, ? extends Integer> entry) {
                Finding f = entry.getModel().at(entry.getIdentifier());

                if (!includeFp && f.isFalsePositive()) {
                    return false;
                }
                if (severity != null && !severity.startsWith("All")
                        && !f.severity().displayName().equals(severity)) {
                    return false;
                }
                if (type != null && !type.startsWith("All") && !f.title().equals(type)) {
                    return false;
                }
                if (text.isEmpty()) {
                    return true;
                }
                if (f.authority().toLowerCase(Locale.ROOT).contains(text)
                        || f.url().toLowerCase(Locale.ROOT).contains(text)
                        || f.title().toLowerCase(Locale.ROOT).contains(text)) {
                    return true;
                }
                for (Evidence e : f.evidence()) {
                    if (e.value().toLowerCase(Locale.ROOT).contains(text)) {
                        return true;
                    }
                }
                return false;
            }
        });
        refreshCounts();
    }

    private void showSelected() {
        Finding f = selectedFinding();
        if (f == null) {
            clearDetail();
            return;
        }

        StringBuilder sb = new StringBuilder();
        sb.append(f.title()).append('\n')
                .append(f.severity().displayName()).append(" / ")
                .append(f.confidence().displayName()).append('\n')
                .append(f.url()).append("\n\n");
        if (!f.detail().isBlank()) {
            sb.append(f.detail()).append("\n\n");
        }
        if (!f.attributes().isEmpty()) {
            f.attributes().forEach((k, v) -> sb.append(k).append(": ").append(v).append('\n'));
            sb.append('\n');
        }
        List<Evidence> evidence = f.evidence();
        sb.append(evidence.size()).append(evidence.size() == 1 ? " match:\n" : " matches:\n");
        for (Evidence e : evidence) {
            sb.append("  • ").append(e.value());
            if (!e.detail().isBlank()) {
                sb.append("   (").append(e.detail()).append(')');
            }
            sb.append('\n');
        }
        evidenceView.setText(sb.toString());
        evidenceView.setCaretPosition(0);

        setEditorContents(requestView, f.ref().requestBytes().orElse(null));
        setEditorContents(responseView, f.ref().responseBytes().orElse(null));

        // Extension-created editors have no marker API, only search highlighting, so
        // point it at the first evidence value.
        if (!evidence.isEmpty()) {
            String needle = evidence.get(0).value();
            if (!needle.isBlank() && needle.length() < 200) {
                try {
                    responseView.setSearchExpression(needle);
                } catch (RuntimeException ignored) {
                    // Not fatal if Burp rejects the expression.
                }
            }
        }
    }

    private void setEditorContents(RawEditor editor, byte[] bytes) {
        try {
            editor.setContents(ByteArray.byteArray(bytes == null ? new byte[0] : bytes));
        } catch (RuntimeException e) {
            log.debug("could not render a message in the viewer: " + e);
        }
    }

    private void clearDetail() {
        evidenceView.setText("");
        setEditorContents(requestView, null);
        setEditorContents(responseView, null);
    }

    private void refreshCounts() {
        int shown = table.getRowCount();
        int total = model.getRowCount();
        long high = model.all().stream().filter(f -> f.severity() == Severity.HIGH).count();
        String base = (shown == total) ? total + " findings" : shown + " of " + total + " findings";
        counts.setText(high > 0 ? base + "  (" + high + " high)" : base);
    }

    /** Renders typed column values; keeps sorting correct by not pre-formatting them. */
    private static final class CellRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            Object display = value;
            if (value instanceof Severity s) {
                display = s.displayName();
            } else if (value instanceof com.ffffff.miner.core.Confidence c) {
                display = c.displayName();
            } else if (value instanceof Instant instant) {
                display = relative(instant);
            }
            Component c = super.getTableCellRendererComponent(table, display, selected, focused, row, column);
            if (c instanceof JComponent jc && display != null) {
                jc.setToolTipText(display.toString());
            }
            return c;
        }

        private static String relative(Instant then) {
            Duration age = Duration.between(then, Instant.now());
            long seconds = Math.max(0, age.getSeconds());
            if (seconds < 60) {
                return seconds + "s ago";
            }
            if (seconds < 3600) {
                return (seconds / 60) + "m ago";
            }
            if (seconds < 86_400) {
                return (seconds / 3600) + "h ago";
            }
            return (seconds / 86_400) + "d ago";
        }
    }
}
