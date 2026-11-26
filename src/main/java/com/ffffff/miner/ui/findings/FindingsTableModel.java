package com.ffffff.miner.ui.findings;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Finding;
import com.ffffff.miner.core.Severity;
import com.ffffff.miner.core.Urls;

import javax.swing.table.AbstractTableModel;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Table model over the findings store.
 *
 * <p>Column values are returned as their natural types ({@link Severity},
 * {@link Confidence}, {@link Integer}, {@link Instant}) rather than pre-formatted
 * strings, so {@code TableRowSorter} sorts correctly - severity by its ordinal rather
 * than alphabetically, counts numerically rather than lexicographically. Rendering is
 * the renderer's job.
 */
public final class FindingsTableModel extends AbstractTableModel {

    static final int COL_SEVERITY = 0;
    static final int COL_CONFIDENCE = 1;
    static final int COL_TYPE = 2;
    static final int COL_HOST = 3;
    static final int COL_PATH = 4;
    static final int COL_EVIDENCE = 5;
    static final int COL_SEEN = 6;
    static final int COL_LAST = 7;

    private static final String[] COLUMNS =
            {"Severity", "Confidence", "Type", "Host", "Path", "Evidence", "Seen", "Last seen"};

    private final List<Finding> rows = new ArrayList<>();
    private final Map<String, Integer> indexById = new HashMap<>();

    public void setAll(List<Finding> findings) {
        rows.clear();
        indexById.clear();
        for (Finding f : findings) {
            indexById.put(f.id(), rows.size());
            rows.add(f);
        }
        fireTableDataChanged();
    }

    public void addAll(List<Finding> findings) {
        if (findings.isEmpty()) {
            return;
        }
        int first = rows.size();
        for (Finding f : findings) {
            if (indexById.containsKey(f.id())) {
                continue;
            }
            indexById.put(f.id(), rows.size());
            rows.add(f);
        }
        if (rows.size() > first) {
            fireTableRowsInserted(first, rows.size() - 1);
        }
    }

    /** Refreshes an existing row in place, if we are showing it. */
    public void update(Finding finding) {
        Integer index = indexById.get(finding.id());
        if (index != null) {
            fireTableRowsUpdated(index, index);
        }
    }

    public void clear() {
        rows.clear();
        indexById.clear();
        fireTableDataChanged();
    }

    public Finding at(int row) {
        return rows.get(row);
    }

    public List<Finding> all() {
        return List.copyOf(rows);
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
    public Class<?> getColumnClass(int column) {
        return switch (column) {
            case COL_SEVERITY -> Severity.class;
            case COL_CONFIDENCE -> Confidence.class;
            case COL_EVIDENCE, COL_SEEN -> Integer.class;
            case COL_LAST -> Instant.class;
            default -> String.class;
        };
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        Finding f = rows.get(rowIndex);
        return switch (columnIndex) {
            case COL_SEVERITY -> f.severity();
            case COL_CONFIDENCE -> f.confidence();
            case COL_TYPE -> f.title();
            case COL_HOST -> f.authority();
            case COL_PATH -> Urls.path(f.url());
            case COL_EVIDENCE -> f.evidence().size();
            case COL_SEEN -> f.occurrences();
            case COL_LAST -> f.lastSeen();
            default -> "";
        };
    }
}
