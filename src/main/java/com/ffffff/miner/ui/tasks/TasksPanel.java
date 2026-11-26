package com.ffffff.miner.ui.tasks;

import com.ffffff.miner.task.TaskHandle;
import com.ffffff.miner.task.TaskManager;
import com.ffffff.miner.task.TaskState;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JProgressBar;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.TableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Duration;
import java.util.List;

/** The Tasks tab: live queue, progress, and cancellation. */
public final class TasksPanel {

    private final JPanel root = new JPanel(new BorderLayout());
    private final Model model = new Model();
    private final JTable table = new JTable(model);
    private final JLabel summary = new JLabel();
    private final TaskManager tasks;

    public TasksPanel(TaskManager tasks) {
        this.tasks = tasks;

        table.setAutoResizeMode(JTable.AUTO_RESIZE_OFF);
        table.setFillsViewportHeight(true);
        int[] widths = {50, 220, 340, 100, 160, 80, 70, 90, 260};
        for (int i = 0; i < widths.length; i++) {
            table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
        }
        table.getColumnModel().getColumn(Model.COL_PROGRESS)
                .setCellRenderer(new ProgressRenderer());
        table.setDefaultRenderer(Object.class, new TooltipRenderer());

        table.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                // Double-click a running task to cancel it.
                if (e.getClickCount() == 2) {
                    TaskHandle t = selected();
                    if (t != null && !t.state().isTerminal()) {
                        t.cancel();
                        model.refresh();
                    }
                }
            }
        });

        root.add(toolbar(), BorderLayout.NORTH);
        root.add(new JScrollPane(table), BorderLayout.CENTER);

        model.refresh();
        tasks.addListener(t -> SwingUtilities.invokeLater(model::refresh));

        // Elapsed time and progress change without any state transition, so poll for
        // repaint rather than firing an event per increment from the scan threads.
        Timer ticker = new Timer(500, e -> {
            if (root.isShowing()) {
                model.refresh();
            }
        });
        ticker.setRepeats(true);
        ticker.start();
    }

    public JPanel component() {
        return root;
    }

    private JPanel toolbar() {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        bar.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));

        JButton cancel = new JButton("Cancel selected");
        cancel.addActionListener(e -> {
            TaskHandle t = selected();
            if (t != null) {
                t.cancel();
                model.refresh();
            }
        });
        bar.add(cancel);

        JButton cancelAll = new JButton("Cancel all");
        cancelAll.addActionListener(e -> {
            tasks.cancelAll();
            model.refresh();
        });
        bar.add(cancelAll);

        JButton clear = new JButton("Clear finished");
        clear.addActionListener(e -> {
            tasks.clearFinished();
            model.refresh();
        });
        bar.add(clear);

        bar.add(Box.createHorizontalStrut(12));
        bar.add(summary);
        return bar;
    }

    private TaskHandle selected() {
        int row = table.getSelectedRow();
        return (row < 0) ? null : model.at(table.convertRowIndexToModel(row));
    }

    private void updateSummary() {
        summary.setText(tasks.activeCount() + " running, "
                + tasks.queuedCount() + " queued, "
                + tasks.poolSize() + " workers");
    }

    private final class Model extends AbstractTableModel {
        /** Index of the "Progress" column, which renders as a bar. */
        static final int COL_PROGRESS = 4;
        private static final String[] COLUMNS =
                {"#", "Task", "Target", "State", "Progress", "Reqs", "Found", "Elapsed", "Message"};

        private List<TaskHandle> rows = List.of();

        void refresh() {
            rows = tasks.tasks();
            fireTableDataChanged();
            updateSummary();
        }

        TaskHandle at(int row) {
            return rows.get(row);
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
            TaskHandle t = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> t.id();
                case 1 -> t.name();
                case 2 -> t.target();
                case 3 -> t.state().name();
                case COL_PROGRESS -> t.percent();
                case 5 -> t.requests();
                case 6 -> t.findings();
                case 7 -> format(t.elapsed());
                default -> t.state() == TaskState.FAILED ? t.error() : t.message();
            };
        }

        private String format(Duration d) {
            long seconds = Math.max(0, d.getSeconds());
            return (seconds < 60)
                    ? seconds + "s"
                    : (seconds / 60) + "m " + (seconds % 60) + "s";
        }
    }

    /** Draws the progress column as a bar, showing a dash when the total is unknown. */
    private static final class ProgressRenderer implements TableCellRenderer {
        private final JProgressBar bar = new JProgressBar(0, 100);
        private final DefaultTableCellRenderer fallback = new DefaultTableCellRenderer();

        ProgressRenderer() {
            bar.setStringPainted(true);
        }

        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            if (!(value instanceof Integer percent)) {
                return fallback.getTableCellRendererComponent(table, value, selected, focused, row, column);
            }
            // A scan that has not yet computed its work list reports -1.
            if (percent < 0) {
                bar.setValue(0);
                bar.setString("\u2014");
            } else {
                bar.setValue(percent);
                bar.setString(percent + "%");
            }
            return bar;
        }
    }

    private static final class TooltipRenderer extends DefaultTableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean selected,
                                                       boolean focused, int row, int column) {
            Component c = super.getTableCellRendererComponent(table, value, selected, focused, row, column);
            if (c instanceof JComponent jc) {
                jc.setToolTipText(value == null ? null : value.toString());
            }
            return c;
        }
    }
}
