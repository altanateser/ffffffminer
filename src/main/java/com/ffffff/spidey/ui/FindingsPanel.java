package com.ffffff.spidey.ui;

import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;
import com.ffffff.spidey.rules.AnalysisResult;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.ListSelectionModel;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * What spidEy has actually found, as opposed to what it suggests testing.
 *
 * <p>The checklist ranks a hundred things to try; a finding is the handful that came back
 * with something: items the tester or a probe confirmed, claims from the AI pass that
 * survived the evidence check, and probe leads. They sat among the checklist rows before,
 * deliberately scored low, so "3 findings kept" pointed at nothing anyone could see.
 *
 * <p>The AI pass's rejections are listed under the table with the validator's reason. Seeing
 * what the model claimed and could not back up is the quickest way to calibrate how far to
 * trust what it kept.
 */
final class FindingsPanel {

    enum Kind {
        CONFIRMED("Confirmed", Look.GREEN),
        AI("AI", Look.PURPLE),
        LEAD("Probe lead", Look.BLUE);

        final String label;
        final Color accent;

        Kind(String label, Color accent) {
            this.label = label;
            this.accent = accent;
        }
    }

    /** Which kind of finding an item is, or null if it is only something to test. */
    static Kind kindOf(ChecklistItem item) {
        if (item.status() == ItemStatus.CONFIRMED) {
            return Kind.CONFIRMED;
        }
        if (item.origin() == Origin.LLM) {
            return Kind.AI;
        }
        if (item.origin() == Origin.SAFE_PROBE) {
            return Kind.LEAD;
        }
        return null;
    }

    private static final DateTimeFormatter CLOCK =
            DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault());

    private final Model model = new Model();
    private final KindRenderer kindRenderer = new KindRenderer();
    private final JTable table = new JTable(model) {
        // Answered here rather than installed, so Burp's theme pass cannot swap it out.
        @Override
        public TableCellRenderer getCellRenderer(int row, int column) {
            return column == 0 ? kindRenderer : super.getCellRenderer(row, column);
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getRowCount() == 0) {
                Graphics2D g2 = Look.smooth(g);
                g2.setColor(Look.muted());
                g2.setFont(getFont().deriveFont(Font.ITALIC));
                int y = 18 + g2.getFontMetrics().getAscent();
                for (String line : List.of(
                        "No findings yet.",
                        "They appear here when the AI pass keeps a claim, a safe probe confirms something,",
                        "or you set a checklist item's status to Confirmed.")) {
                    g2.drawString(line, 14, y);
                    y += g2.getFontMetrics().getHeight();
                }
                g2.dispose();
            }
        }
    };
    private final JLabel passLine = new Look.Muted(" ");
    private final JLabel rejectedCount = new Look.Muted("");
    private final JTextArea rejected = new JTextArea(4, 40);
    private final JPanel rejectedBox = new JPanel(new BorderLayout(0, 4));
    private final JPanel root = new JPanel(new BorderLayout());

    FindingsPanel() {
        table.setName("spidey.findings");
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        table.setRowHeight(Math.max(table.getRowHeight(), table.getFontMetrics(table.getFont()).getHeight() + 8));
        table.getColumnModel().getColumn(0).setPreferredWidth(96);
        table.getColumnModel().getColumn(0).setMaxWidth(120);
        table.getColumnModel().getColumn(1).setPreferredWidth(50);
        table.getColumnModel().getColumn(1).setMaxWidth(64);
        table.getColumnModel().getColumn(2).setPreferredWidth(320);
        table.getColumnModel().getColumn(3).setPreferredWidth(220);
        table.getColumnModel().getColumn(4).setPreferredWidth(90);

        rejected.setName("spidey.findings.rejected");
        rejected.setEditable(false);
        rejected.setLineWrap(true);
        rejected.setWrapStyleWord(true);
        rejected.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        JLabel rejectedTitle = new Look.Muted("REJECTED BY THE EVIDENCE CHECK");
        rejectedTitle.setFont(Look.scaled(rejectedTitle.getFont(), 0.85f, Font.BOLD));
        rejectedCount.setFont(Look.scaled(rejectedCount.getFont(), 0.85f, Font.PLAIN));
        JPanel rejectedHeader = new JPanel(new java.awt.FlowLayout(java.awt.FlowLayout.LEFT, 6, 0));
        rejectedHeader.setOpaque(false);
        rejectedHeader.add(rejectedTitle);
        rejectedHeader.add(rejectedCount);
        JScrollPane rejectedScroll = new JScrollPane(rejected);
        rejectedScroll.setPreferredSize(new Dimension(300, 110));
        rejectedBox.add(rejectedHeader, BorderLayout.NORTH);
        rejectedBox.add(rejectedScroll, BorderLayout.CENTER);
        rejectedBox.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));
        rejectedBox.setVisible(false);

        passLine.setName("spidey.findings.pass");
        passLine.setBorder(BorderFactory.createEmptyBorder(8, 12, 6, 12));

        root.add(passLine, BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);
        root.add(rejectedBox, BorderLayout.SOUTH);
    }

    JComponent component() {
        return root;
    }

    JTable table() {
        return table;
    }

    int count() {
        return model.rows.size();
    }

    ChecklistItem selected() {
        return model.itemAt(table.getSelectedRow());
    }

    String selectedId() {
        ChecklistItem item = selected();
        return item == null ? null : item.id();
    }

    /** Selects a finding by id; false if it is not one. */
    boolean select(String itemId) {
        for (int i = 0; i < model.rows.size(); i++) {
            if (model.rows.get(i).id().equals(itemId)) {
                table.setRowSelectionInterval(i, i);
                table.scrollRectToVisible(table.getCellRect(i, 0, true));
                return true;
            }
        }
        return false;
    }

    boolean contains(String itemId) {
        return model.rows.stream().anyMatch(i -> i.id().equals(itemId));
    }

    /**
     * Rebuilds from the current result, keeping {@code keepId} selected if it is still a
     * finding. The caller guards its own selection listener while this runs.
     */
    void refresh(AnalysisResult result, SpideyContext.AiPassReport pass, String keepId) {
        List<ChecklistItem> findings = new ArrayList<>();
        for (ChecklistItem item : result.checklist()) {
            if (kindOf(item) != null) {
                findings.add(item);
            }
        }
        findings.sort(Comparator
                .comparing((ChecklistItem i) -> i.status().isClosed() && i.status() != ItemStatus.CONFIRMED)
                .thenComparing(i -> kindOf(i).ordinal())
                .thenComparing(ChecklistItem::score, Comparator.reverseOrder())
                .thenComparing(ChecklistItem::title));
        model.set(findings, result.templatesByKey());
        if (keepId != null) {
            select(keepId);
        }

        if (pass == null) {
            passLine.setText("No AI pass yet this session. Analyze with AI reviews the mapped endpoints"
                    + " and its surviving claims are listed here.");
        } else {
            passLine.setText("Last AI pass: " + pass.model() + " at " + CLOCK.format(pass.when()) + "  ·  "
                    + Math.round(pass.millis() / 1000.0) + " s  ·  " + pass.kept() + " kept, "
                    + pass.rejected().size() + " rejected");
        }
        boolean anyRejected = pass != null && !pass.rejected().isEmpty();
        rejectedBox.setVisible(anyRejected);
        if (anyRejected) {
            rejectedCount.setText(String.valueOf(pass.rejected().size()));
            StringBuilder text = new StringBuilder();
            for (var rejection : pass.rejected()) {
                if (!text.isEmpty()) {
                    text.append('\n');
                }
                text.append("•  ").append(rejection.title()).append("\n     ").append(rejection.reason());
            }
            if (!rejected.getText().contentEquals(text)) {
                rejected.setText(text.toString());
                rejected.setCaretPosition(0);
            }
        }
        root.revalidate();
    }

    // ------------------------------------------------------------------ table

    private static final class Model extends AbstractTableModel {

        private static final String[] COLUMNS = {"Kind", "Score", "Finding", "Endpoint", "Status"};

        private List<ChecklistItem> rows = List.of();
        private Map<String, EndpointTemplate> endpoints = Map.of();

        void set(List<ChecklistItem> rows, Map<String, EndpointTemplate> endpoints) {
            this.rows = List.copyOf(rows);
            this.endpoints = endpoints;
            fireTableDataChanged();
        }

        ChecklistItem itemAt(int row) {
            return row >= 0 && row < rows.size() ? rows.get(row) : null;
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
        public Object getValueAt(int row, int column) {
            ChecklistItem item = rows.get(row);
            return switch (column) {
                case 0 -> kindOf(item).label;
                case 1 -> item.score();
                case 2 -> item.title();
                case 3 -> {
                    EndpointTemplate t = endpoints.get(item.endpointKey());
                    yield t == null ? "(no longer mapped)" : t.label();
                }
                default -> item.status().displayName();
            };
        }
    }

    /** The kind as a coloured pill, so the three sorts of finding separate at a glance. */
    private final class KindRenderer extends JComponent implements TableCellRenderer {

        private Kind kind = Kind.AI;
        private boolean selected;
        private Color bg = Color.WHITE;
        private Color fg = Color.BLACK;

        @Override
        public Component getTableCellRendererComponent(JTable t, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            ChecklistItem item = model.itemAt(row);
            kind = item == null ? Kind.AI : kindOf(item);
            selected = isSelected;
            bg = isSelected ? t.getSelectionBackground() : t.getBackground();
            fg = isSelected ? t.getSelectionForeground() : t.getForeground();
            setFont(t.getFont());
            return this;
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = Look.smooth(g);
            g2.setColor(bg);
            g2.fillRect(0, 0, getWidth(), getHeight());
            Font small = Look.scaled(getFont(), 0.85f, Font.BOLD);
            FontMetrics fm = g2.getFontMetrics(small);
            int w = fm.stringWidth(kind.label) + 14;
            int h = fm.getHeight() + 2;
            int x = 6;
            int y = (getHeight() - h) / 2;
            g2.setColor(selected ? Look.mix(kind.accent, bg, 0.45) : Look.tint(kind.accent));
            g2.fillRoundRect(x, y, w, h, h, h);
            g2.setColor(selected ? fg : Look.ink(kind.accent));
            g2.setFont(small);
            g2.drawString(kind.label, x + 7, y + (h + fm.getAscent() - fm.getDescent()) / 2);
            g2.dispose();
        }
    }
}
