package com.ffffff.miner.ui.log;

import com.ffffff.miner.config.CoreSettings;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.logging.LogEntry;
import com.ffffff.miner.logging.LogLevel;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.ui.common.EdtBatcher;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableRowSorter;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * Live log view.
 *
 * <p>Entries arrive from every worker thread, so they are funnelled through an
 * {@link EdtBatcher} and appended in batches. The backing list is capped at the same
 * size as the ring buffer, so a long auto-mine run cannot grow the UI without bound.
 */
public final class LogPanel {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("HH:mm:ss.SSS").withZone(ZoneId.systemDefault());

    private final JPanel root = new JPanel(new BorderLayout());
    private final Model model;
    private final JTable table;
    private final TableRowSorter<Model> sorter;
    private final EdtBatcher<LogEntry> batcher;

    private final JComboBox<String> levelFilter =
            new JComboBox<>(new String[]{"ALL", "TRACE", "DEBUG", "INFO", "WARN", "ERROR"});
    private final JTextField tagFilter = new JTextField(14);
    private final JCheckBox autoScroll = new JCheckBox("Auto-scroll", true);
    private final JLabel counts = new JLabel();

    public LogPanel(MinerLog log, SettingsRegistry registry, CoreSettings settings) {
        this.model = new Model(registry.get(settings.logBufferLines));
        this.table = new JTable(model);
        this.sorter = new TableRowSorter<>(model);

        table.setRowSorter(sorter);
        table.setAutoCreateColumnsFromModel(true);
        table.setFillsViewportHeight(true);

        // Log lines are frequently wider than the viewport. With the default resize mode
        // the Message column is squeezed and silently truncated with no way to read the
        // rest; turning resizing off lets the scroll pane provide a horizontal scrollbar.
        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.getColumnModel().getColumn(0).setPreferredWidth(90);
        table.getColumnModel().getColumn(1).setPreferredWidth(55);
        table.getColumnModel().getColumn(2).setPreferredWidth(130);
        table.getColumnModel().getColumn(3).setPreferredWidth(1400);

        // ...and a tooltip, so a long line is readable without scrolling at all.
        table.setDefaultRenderer(Object.class, new DefaultTableCellRenderer() {
            @Override
            public Component getTableCellRendererComponent(JTable t, Object value, boolean selected,
                                                           boolean focused, int row, int column) {
                Component c = super.getTableCellRendererComponent(t, value, selected, focused, row, column);
                if (c instanceof JComponent jc) {
                    jc.setToolTipText(value == null ? null : value.toString());
                }
                return c;
            }
        });

        root.add(toolbar(log), BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);

        // Seed with whatever was logged before the UI existed - bootstrap messages are
        // exactly the ones worth not losing.
        model.addAll(log.buffer().snapshot());
        refreshCounts();

        this.batcher = new EdtBatcher<>(100, 20_000, this::append);
        log.addListener(batcher::add);
    }

    public JPanel component() {
        return root;
    }

    private JPanel toolbar(MinerLog log) {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        bar.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));

        bar.add(new JLabel("Level:"));
        levelFilter.addActionListener(e -> applyFilter());
        bar.add(levelFilter);

        bar.add(new JLabel("Tag:"));
        tagFilter.setToolTipText("Prefix match, e.g. \"param\" or \"js.secrets\"");
        tagFilter.getDocument().addDocumentListener(new DocumentListener() {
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
        bar.add(tagFilter);

        bar.add(autoScroll);

        JButton clear = new JButton("Clear");
        clear.addActionListener(e -> {
            log.buffer().clear();
            model.clear();
            refreshCounts();
        });
        bar.add(clear);

        bar.add(Box.createHorizontalStrut(12));
        bar.add(counts);
        return bar;
    }

    private void applyFilter() {
        String level = (String) levelFilter.getSelectedItem();
        String tag = tagFilter.getText().trim();

        LogLevel min = "ALL".equals(level) ? null : LogLevel.valueOf(level);

        sorter.setRowFilter(new RowFilter<>() {
            @Override
            public boolean include(Entry<? extends Model, ? extends Integer> entry) {
                LogEntry e = entry.getModel().at(entry.getIdentifier());
                if (min != null && !e.level().atLeast(min)) {
                    return false;
                }
                return tag.isEmpty() || e.tag().startsWith(tag);
            }
        });
        refreshCounts();
    }

    private void append(List<LogEntry> batch) {
        model.addAll(batch);
        refreshCounts();
        if (autoScroll.isSelected() && table.getRowCount() > 0) {
            SwingUtilities.invokeLater(() -> {
                int last = table.getRowCount() - 1;
                table.scrollRectToVisible(table.getCellRect(last, 0, true));
            });
        }
    }

    private void refreshCounts() {
        int shown = table.getRowCount();
        int total = model.getRowCount();
        long dropped = batcher == null ? 0 : batcher.droppedCount();
        counts.setText(shown == total
                ? total + " lines" + (dropped > 0 ? "  (" + dropped + " dropped)" : "")
                : shown + " of " + total + " lines");
    }

    /** Fixed-capacity table model; oldest rows fall off the front. */
    private static final class Model extends AbstractTableModel {
        private static final String[] COLUMNS = {"Time", "Level", "Tag", "Message"};

        private final List<LogEntry> rows = new ArrayList<>();
        private final int capacity;

        Model(int capacity) {
            this.capacity = Math.max(100, capacity);
        }

        LogEntry at(int row) {
            return rows.get(row);
        }

        void addAll(List<LogEntry> entries) {
            if (entries.isEmpty()) {
                return;
            }
            rows.addAll(entries);
            int excess = rows.size() - capacity;
            if (excess > 0) {
                rows.subList(0, excess).clear();
                fireTableDataChanged();
            } else {
                int end = rows.size() - 1;
                fireTableRowsInserted(end - entries.size() + 1, end);
            }
        }

        void clear() {
            rows.clear();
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
            LogEntry e = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> TIME.format(e.at());
                case 1 -> e.level().name();
                case 2 -> e.tag();
                default -> e.error() == null
                        ? e.message()
                        : e.message() + "  <-- " + e.error();
            };
        }
    }
}
