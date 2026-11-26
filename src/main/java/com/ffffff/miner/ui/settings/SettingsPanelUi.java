package com.ffffff.miner.ui.settings;

import com.ffffff.miner.config.SettingDefinition;
import com.ffffff.miner.config.SettingsRegistry;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JFormattedTextField;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTextField;
import javax.swing.ScrollPaneConstants;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The Settings tab, generated entirely from {@link SettingsRegistry}.
 *
 * <p>Nothing here knows about any specific setting. An engine that registers a new
 * definition gets an editor for free, which is the whole reason the registry is typed -
 * upstream param-miner hand-built its settings dialog and its ~77 keys drifted from it.
 */
public final class SettingsPanelUi {

    /** Roughly the width of the description column, in characters. */
    private static final int HINT_WRAP_COLUMNS = 96;

    private final JPanel root = new JPanel(new BorderLayout());
    private final SettingsRegistry registry;
    private final List<Runnable> refreshers = new ArrayList<>();

    public SettingsPanelUi(SettingsRegistry registry, String storeDescription) {
        this.registry = registry;

        JPanel content = new JPanel();
        content.setLayout(new BoxLayout(content, BoxLayout.Y_AXIS));
        content.setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        for (Map.Entry<String, List<SettingDefinition<?>>> section : bySection().entrySet()) {
            content.add(sectionPanel(section.getKey(), section.getValue()));
            content.add(Box.createVerticalStrut(10));
        }
        content.add(Box.createVerticalGlue());

        JScrollPane scroll = new JScrollPane(content,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED,
                ScrollPaneConstants.HORIZONTAL_SCROLLBAR_AS_NEEDED);
        scroll.getVerticalScrollBar().setUnitIncrement(16);

        root.add(scroll, BorderLayout.CENTER);
        root.add(footer(storeDescription), BorderLayout.SOUTH);
    }

    public JPanel component() {
        return root;
    }

    private Map<String, List<SettingDefinition<?>>> bySection() {
        Map<String, List<SettingDefinition<?>>> grouped = new LinkedHashMap<>();
        for (SettingDefinition<?> d : registry.definitions()) {
            grouped.computeIfAbsent(d.section(), k -> new ArrayList<>()).add(d);
        }
        return grouped;
    }

    private JPanel sectionPanel(String section, List<SettingDefinition<?>> definitions) {
        JPanel panel = new JPanel(new GridBagLayout());
        panel.setBorder(BorderFactory.createTitledBorder(registry.sectionTitle(section)));
        panel.setAlignmentX(Component.LEFT_ALIGNMENT);

        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(3, 6, 3, 6);
        c.anchor = GridBagConstraints.WEST;

        int row = 0;
        for (SettingDefinition<?> definition : definitions) {
            JComponent editor = editorFor(definition);
            if (!definition.description().isBlank()) {
                editor.setToolTipText(definition.description());
            }

            c.gridx = 0;
            c.gridy = row;
            c.weightx = 0;
            c.fill = GridBagConstraints.NONE;
            JLabel label = new JLabel(definition.label());
            label.setToolTipText(definition.key());
            panel.add(label, c);

            c.gridx = 1;
            c.weightx = 1;
            c.fill = GridBagConstraints.HORIZONTAL;
            panel.add(editor, c);
            row++;

            if (!definition.description().isBlank()) {
                c.gridx = 1;
                c.gridy = row;
                c.fill = GridBagConstraints.HORIZONTAL;
                panel.add(hint(definition.description()), c);
                row++;
            }
        }
        return panel;
    }

    /**
     * Multi-line hint text.
     *
     * <p>Deliberately not HTML. Burp sets Swing's {@code html.disable} property, so a
     * JLabel whose text starts with {@code <html>} renders the markup literally rather
     * than formatting it. Wrapping is therefore done here, one JLabel per line - which
     * also sidesteps JTextArea's preferred-height-depends-on-assigned-width problem
     * inside a GridBagLayout.
     */
    private static JComponent hint(String text) {
        JPanel lines = new JPanel();
        lines.setLayout(new BoxLayout(lines, BoxLayout.Y_AXIS));
        lines.setOpaque(false);
        lines.setAlignmentX(Component.LEFT_ALIGNMENT);

        for (String line : wrap(text, HINT_WRAP_COLUMNS)) {
            JLabel label = new JLabel(line);
            label.setFont(label.getFont().deriveFont(
                    Font.PLAIN, label.getFont().getSize2D() - 1.5f));
            label.setEnabled(false);
            label.setAlignmentX(Component.LEFT_ALIGNMENT);
            lines.add(label);
        }
        lines.setToolTipText(text);
        return lines;
    }

    /** Greedy word wrap. Words longer than the limit are kept whole rather than split. */
    static List<String> wrap(String text, int columns) {
        List<String> out = new ArrayList<>();
        StringBuilder line = new StringBuilder();
        for (String word : text.split("\\s+")) {
            if (word.isEmpty()) {
                continue;
            }
            if (line.length() > 0 && line.length() + 1 + word.length() > columns) {
                out.add(line.toString());
                line.setLength(0);
            }
            if (line.length() > 0) {
                line.append(' ');
            }
            line.append(word);
        }
        if (line.length() > 0) {
            out.add(line.toString());
        }
        return out.isEmpty() ? List.of("") : out;
    }

    private JComponent editorFor(SettingDefinition<?> definition) {
        return switch (definition.type()) {
            case BOOLEAN -> boolEditor(cast(definition));
            case INTEGER -> intEditor(cast(definition));
            case ENUM -> enumEditor(cast(definition));
            case PATH -> pathEditor(cast(definition));
            case DOUBLE, STRING -> textEditor(definition);
        };
    }

    @SuppressWarnings("unchecked")
    private static <T> SettingDefinition<T> cast(SettingDefinition<?> definition) {
        return (SettingDefinition<T>) definition;
    }

    @SuppressWarnings("unchecked")
    private void setRaw(SettingDefinition<?> definition, Object value) {
        registry.set((SettingDefinition<Object>) definition, value);
    }

    private JComponent boolEditor(SettingDefinition<Boolean> definition) {
        JCheckBox box = new JCheckBox();
        box.setSelected(registry.get(definition));
        box.addActionListener(e -> setRaw(definition, box.isSelected()));
        refreshers.add(() -> box.setSelected(registry.get(definition)));
        return box;
    }

    private JComponent intEditor(SettingDefinition<Integer> definition) {
        int min = (definition.min() == null) ? Integer.MIN_VALUE : definition.min();
        int max = (definition.max() == null) ? Integer.MAX_VALUE : definition.max();
        JSpinner spinner = new JSpinner(
                new SpinnerNumberModel((int) registry.get(definition), min, max, 1));

        // Without this the editor renders "20,000", which reads like two fields.
        JSpinner.NumberEditor editor = new JSpinner.NumberEditor(spinner, "#");
        editor.getFormat().setGroupingUsed(false);
        spinner.setEditor(editor);

        JFormattedTextField field = editor.getTextField();
        field.setHorizontalAlignment(JFormattedTextField.LEFT);

        spinner.setPreferredSize(new Dimension(120, spinner.getPreferredSize().height));
        spinner.setMaximumSize(new Dimension(120, spinner.getPreferredSize().height));
        spinner.addChangeListener(e -> setRaw(definition, spinner.getValue()));
        refreshers.add(() -> spinner.setValue(registry.get(definition)));

        // Left-align inside the stretched grid cell instead of spanning the whole row.
        JPanel holder = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        holder.setOpaque(false);
        holder.add(spinner);
        return holder;
    }

    private JComponent enumEditor(SettingDefinition<String> definition) {
        JComboBox<String> combo = new JComboBox<>(definition.options().toArray(new String[0]));
        combo.setSelectedItem(registry.get(definition));
        combo.addActionListener(e -> setRaw(definition, combo.getSelectedItem()));
        refreshers.add(() -> combo.setSelectedItem(registry.get(definition)));

        JPanel holder = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        holder.setOpaque(false);
        holder.add(combo);
        return holder;
    }

    private JComponent textEditor(SettingDefinition<?> definition) {
        // The Object cast is load-bearing: String.valueOf has a char[] overload, and with
        // an unbounded generic the compiler will happily bind to it, which blows up with a
        // ClassCastException the first time a non-String setting is rendered.
        JTextField field = new JTextField(currentText(definition), 40);
        field.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                commit();
            }

            public void removeUpdate(DocumentEvent e) {
                commit();
            }

            public void changedUpdate(DocumentEvent e) {
                commit();
            }

            private void commit() {
                setRaw(definition, field.getText());
            }
        });
        refreshers.add(() -> field.setText(currentText(definition)));

        JPanel holder = new JPanel(new FlowLayout(FlowLayout.LEFT, 0, 0));
        holder.setOpaque(false);
        holder.add(field);
        return holder;
    }

    private String currentText(SettingDefinition<?> definition) {
        Object value = registry.get(cast(definition));
        return (value == null) ? "" : value.toString();
    }

    private JComponent pathEditor(SettingDefinition<String> definition) {
        JPanel row = new JPanel(new BorderLayout(4, 0));
        row.setOpaque(false);

        JTextField field = new JTextField(registry.get(definition));
        field.getDocument().addDocumentListener(new DocumentListener() {
            public void insertUpdate(DocumentEvent e) {
                setRaw(definition, field.getText());
            }

            public void removeUpdate(DocumentEvent e) {
                setRaw(definition, field.getText());
            }

            public void changedUpdate(DocumentEvent e) {
                setRaw(definition, field.getText());
            }
        });

        JButton browse = new JButton("Browse...");
        browse.addActionListener(e -> {
            JFileChooser chooser = new JFileChooser();
            String current = field.getText();
            if (current != null && !current.isBlank()) {
                File f = new File(current);
                chooser.setCurrentDirectory(f.isDirectory() ? f : f.getParentFile());
            }
            if (chooser.showOpenDialog(row) == JFileChooser.APPROVE_OPTION) {
                field.setText(chooser.getSelectedFile().getAbsolutePath());
            }
        });

        row.add(field, BorderLayout.CENTER);
        row.add(browse, BorderLayout.EAST);
        refreshers.add(() -> field.setText(registry.get(definition)));
        return row;
    }

    private JPanel footer(String storeDescription) {
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 4));
        bar.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));

        JButton reset = new JButton("Reset to defaults");
        reset.addActionListener(e -> {
            int answer = JOptionPane.showConfirmDialog(root,
                    "Reset every ffffffminer setting to its default?",
                    "Reset settings", JOptionPane.OK_CANCEL_OPTION, JOptionPane.WARNING_MESSAGE);
            if (answer == JOptionPane.OK_OPTION) {
                registry.resetToDefaults();
                SwingUtilities.invokeLater(() -> refreshers.forEach(Runnable::run));
            }
        });
        bar.add(reset);

        JLabel where = new JLabel("Stored in: " + storeDescription);
        where.setFont(where.getFont().deriveFont(where.getFont().getSize2D() - 1f));
        where.setEnabled(false);
        bar.add(where);
        return bar;
    }
}
