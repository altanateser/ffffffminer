package com.ffffff.spidey.ui;

import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.runner.SpideyAuditLog;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

/**
 * Everything spidEy sent, and everything it refused to send.
 *
 * <p>Exists to answer one question completely: <em>what did your tool actually do to my
 * system?</em> On a client engagement that question is reasonable, it gets asked, and "I think
 * only safe things" is not an answer. Refusals are shown alongside sends because a log of
 * successes cannot demonstrate that anything was withheld.
 */
public final class RunsPanel {

    private final SpideyContext context;
    private final JPanel root = new JPanel(new BorderLayout());
    private final AuditTableModel model = new AuditTableModel();
    private final JLabel summary = new JLabel(" ");

    public RunsPanel(SpideyContext context) {
        this.context = context;

        JButton refresh = new JButton("Refresh");
        JButton export = new JButton("Export…");
        JButton clear = new JButton("Clear");

        refresh.addActionListener(e -> refresh());
        export.addActionListener(e -> export());
        clear.addActionListener(e -> {
            context.audit().clear();
            refresh();
        });

        JPanel toolbar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        toolbar.add(refresh);
        toolbar.add(export);
        toolbar.add(clear);
        toolbar.add(summary);

        JTable table = new JTable(model);
        table.getColumnModel().getColumn(0).setPreferredWidth(150);
        table.getColumnModel().getColumn(1).setPreferredWidth(70);
        table.getColumnModel().getColumn(2).setPreferredWidth(60);
        table.getColumnModel().getColumn(3).setPreferredWidth(420);
        table.getColumnModel().getColumn(4).setPreferredWidth(50);
        table.getColumnModel().getColumn(5).setPreferredWidth(260);

        root.add(toolbar, BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);
        root.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        refresh();
    }

    public Component component() {
        return root;
    }

    public void refresh() {
        model.setRows(context.audit().entries());
        summary.setText("   " + context.audit().summary()
                + (context.audit().dropped() > 0
                ? "   (" + context.audit().dropped() + " older entries dropped)" : ""));
    }

    private void export() {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle("Export spidEy activity log");
        chooser.setSelectedFile(new java.io.File("spidey-activity.tsv"));
        if (chooser.showSaveDialog(root) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path target = chooser.getSelectedFile().toPath();
        try {
            Files.writeString(target, context.audit().toDelimitedText());
            summary.setText("   written to " + target);
        } catch (IOException e) {
            summary.setText("   could not write " + target + ": " + e.getMessage());
        }
    }

    private static final class AuditTableModel extends AbstractTableModel {

        private static final String[] COLUMNS = {"Time", "Outcome", "Method", "URL", "Status", "Reason"};

        private final transient List<SpideyAuditLog.Entry> rows = new java.util.ArrayList<>();

        void setRows(List<SpideyAuditLog.Entry> entries) {
            rows.clear();
            rows.addAll(entries);
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return COLUMNS.length;
        }

        @Override
        public String getColumnName(int column) {
            return COLUMNS[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            SpideyAuditLog.Entry entry = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> entry.at().toString();
                case 1 -> entry.outcome().name();
                case 2 -> entry.method();
                case 3 -> entry.url();
                case 4 -> entry.status() == 0 ? "" : String.valueOf(entry.status());
                case 5 -> entry.reason();
                default -> "";
            };
        }
    }
}
