package com.ffffff.spidey.ui;

import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Origin;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The ranked checklist, as a table.
 *
 * <p>Holds a filtered view over the full result rather than the result itself, so filtering
 * by surface or by status never mutates the analysis. {@link #setRows} replaces the view
 * wholesale and fires one structure event: on a checklist of several hundred rows, firing
 * per-row events is the difference between an instant repaint and a visible stutter.
 */
public final class ChecklistTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {"", "Score", "Test", "Endpoint", "Skill", "Status"};

    private final transient List<ChecklistItem> rows = new ArrayList<>();
    private transient Map<String, EndpointTemplate> endpoints = Map.of();
    private transient java.util.Set<String> newSurfaces = java.util.Set.of();

    /** Surfaces live mode announced since the last full analysis, marked NEW in the table. */
    public void setNewSurfaces(java.util.Set<String> ids) {
        this.newSurfaces = ids == null ? java.util.Set.of() : ids;
    }

    public void setRows(List<ChecklistItem> items, Map<String, EndpointTemplate> byKey) {
        rows.clear();
        rows.addAll(items);
        this.endpoints = byKey;
        fireTableDataChanged();
    }

    public ChecklistItem itemAt(int row) {
        return row >= 0 && row < rows.size() ? rows.get(row) : null;
    }

    public EndpointTemplate endpointFor(ChecklistItem item) {
        return item == null ? null : endpoints.get(item.endpointKey());
    }

    /**
     * Where an item came from, at a glance.
     *
     * <p>A model's suggestion and a probe's observation deserve different amounts of trust from
     * a rule's detection, and a surface that appeared while the tester was browsing deserves
     * their attention now - so each gets a marker rather than a column of words.
     */
    private String marker(ChecklistItem item) {
        if (item.origin() == Origin.LLM) {
            return "AI";
        }
        if (item.origin() == Origin.SAFE_PROBE) {
            return "PRB";
        }
        return newSurfaces.contains(item.surfaceId()) ? "NEW" : "";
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
        return column == 1 ? Double.class : String.class;
    }

    @Override
    public Object getValueAt(int rowIndex, int columnIndex) {
        ChecklistItem item = rows.get(rowIndex);
        return switch (columnIndex) {
            // A marker rather than a column of words: origin matters at a glance but does not
            // deserve the width, and a tester must never mistake a model's suggestion for a
            // deterministic detection.
            case 0 -> marker(item);
            case 1 -> item.score();
            case 2 -> item.title();
            case 3 -> {
                EndpointTemplate endpoint = endpoints.get(item.endpointKey());
                yield endpoint == null ? "" : endpoint.label();
            }
            case 4 -> item.skillId();
            case 5 -> item.status() == ItemStatus.TODO ? "" : item.status().displayName();
            default -> "";
        };
    }
}
