package com.ffffff.spidey.ui;

import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.model.EndpointTemplate;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.JTree;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreeCellRenderer;
import javax.swing.tree.TreePath;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.event.KeyAdapter;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;

/**
 * Chooses what the AI pass reviews: hosts, and endpoints within them, as a checkbox tree.
 *
 * <p>Proxy history is mostly other people's hosts - fonts, analytics, tag managers - and a pass
 * over all of it spends most of its time and context on traffic nobody is testing. Whole hosts
 * can be ticked or unticked in one click; a host opens to its endpoints for finer choices.
 *
 * <p>Built as a plain panel so the tab can show it in a dialog and a test can drive it
 * without one.
 */
final class AiScopePanel {

    private final Map<String, List<EndpointTemplate>> byHost = new TreeMap<>();
    private final Set<String> checked = new HashSet<>();
    private final Set<String> treeKeys;

    private final JPanel root = new JPanel(new BorderLayout(0, 8));
    private final JTextField filter = new JTextField(18);
    private final JButton all = new JButton("All");
    private final JButton none = new JButton("None");
    private final JButton fromTree = new JButton("Tree selection");
    private final JLabel count = new JLabel(" ");
    private final DefaultMutableTreeNode treeRoot = new DefaultMutableTreeNode("hosts");
    private final DefaultTreeModel treeModel = new DefaultTreeModel(treeRoot);
    private final Renderer renderer = new Renderer();
    private final JTree tree = new JTree(treeModel) {
        // Answered here so Burp's theme pass cannot swap the checkboxes out for plain labels.
        @Override
        public TreeCellRenderer getCellRenderer() {
            return renderer;
        }
    };

    /**
     * @param candidates the endpoints the pass can review (static files are never offered)
     * @param remembered the last choice, applied to these candidates
     * @param treeKeys   what is selected in the Attack surface tree, offered as a one-click choice
     * @param preferTree start from the tree selection instead of the remembered choice
     */
    AiScopePanel(List<EndpointTemplate> candidates, SpideyContext.AiScope remembered, Set<String> treeKeys,
                 boolean preferTree) {
        for (EndpointTemplate t : candidates) {
            byHost.computeIfAbsent(t.host(), h -> new ArrayList<>()).add(t);
        }
        byHost.values().forEach(list -> list.sort((a, b) -> a.label().compareTo(b.label())));
        Set<String> candidateKeys = new HashSet<>();
        candidates.forEach(t -> candidateKeys.add(t.key()));
        this.treeKeys = new HashSet<>(treeKeys == null ? Set.of() : treeKeys);
        this.treeKeys.retainAll(candidateKeys);

        if (preferTree && !this.treeKeys.isEmpty()) {
            checked.addAll(this.treeKeys);
        } else {
            for (EndpointTemplate t : candidates) {
                if (remembered == null || remembered.includes(t)) {
                    checked.add(t.key());
                }
            }
        }
        build();
        rebuild();
    }

    JComponent component() {
        return root;
    }

    /** The endpoints to review. */
    Set<String> selectedKeys() {
        return Set.copyOf(checked);
    }

    /** The choice to remember: whole hosts left out, plus single endpoints left out of the rest. */
    SpideyContext.AiScope rememberedScope() {
        Set<String> hosts = new LinkedHashSet<>();
        Set<String> keys = new LinkedHashSet<>();
        for (var entry : byHost.entrySet()) {
            long on = entry.getValue().stream().filter(t -> checked.contains(t.key())).count();
            if (on == 0) {
                hosts.add(entry.getKey());
            } else {
                entry.getValue().stream().filter(t -> !checked.contains(t.key()))
                        .forEach(t -> keys.add(t.key()));
            }
        }
        return new SpideyContext.AiScope(hosts, keys);
    }

    String countText() {
        return count.getText();
    }

    void setAll(boolean on) {
        checked.clear();
        if (on) {
            byHost.values().forEach(list -> list.forEach(t -> checked.add(t.key())));
        }
        changed();
    }

    void useTreeSelection() {
        checked.clear();
        checked.addAll(treeKeys);
        changed();
    }

    /** Ticks every endpoint on a host if any is unticked, otherwise unticks them all. */
    void toggleHost(String host) {
        List<EndpointTemplate> list = byHost.getOrDefault(host, List.of());
        boolean allOn = list.stream().allMatch(t -> checked.contains(t.key()));
        for (EndpointTemplate t : list) {
            if (allOn) {
                checked.remove(t.key());
            } else {
                checked.add(t.key());
            }
        }
        changed();
    }

    void toggleEndpoint(String key) {
        if (!checked.remove(key)) {
            checked.add(key);
        }
        changed();
    }

    void setFilter(String text) {
        filter.setText(text);
        rebuild();
    }

    // ------------------------------------------------------------------ construction

    private void build() {
        JLabel intro = new JLabel("Choose what the model reviews. Static files are never sent."
                + " Your choice is remembered for the next pass.");
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        bar.add(all);
        bar.add(none);
        fromTree.setText("Tree selection (" + treeKeys.size() + ")");
        fromTree.setEnabled(!treeKeys.isEmpty());
        fromTree.setToolTipText(treeKeys.isEmpty()
                ? "Select a host, skill or endpoint in the Attack surface tree to use this"
                : "Only what is selected in the Attack surface tree");
        bar.add(fromTree);
        bar.add(new JLabel("   Filter:"));
        filter.setToolTipText("Show only hosts and endpoints containing this text");
        bar.add(filter);

        JPanel top = new JPanel(new BorderLayout(0, 6));
        top.add(intro, BorderLayout.NORTH);
        top.add(bar, BorderLayout.SOUTH);

        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setToggleClickCount(0);
        tree.setRowHeight(0);
        tree.setName("spidey.aiScope.tree");
        JScrollPane scroll = new JScrollPane(tree);
        scroll.setPreferredSize(new Dimension(620, 380));

        count.setName("spidey.aiScope.count");
        count.setFont(count.getFont().deriveFont(Font.BOLD));

        root.setBorder(BorderFactory.createEmptyBorder(4, 2, 4, 2));
        root.add(top, BorderLayout.NORTH);
        root.add(scroll, BorderLayout.CENTER);
        root.add(count, BorderLayout.SOUTH);

        all.addActionListener(e -> setAll(true));
        none.addActionListener(e -> setAll(false));
        fromTree.addActionListener(e -> useTreeSelection());
        filter.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                rebuild();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                rebuild();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                rebuild();
            }
        });
        tree.addMouseListener(new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent e) {
                TreePath path = tree.getPathForLocation(e.getX(), e.getY());
                if (path != null) {
                    toggle(path);
                }
            }
        });
        tree.addKeyListener(new KeyAdapter() {
            @Override
            public void keyPressed(KeyEvent e) {
                if (e.getKeyCode() == KeyEvent.VK_SPACE && tree.getSelectionPath() != null) {
                    toggle(tree.getSelectionPath());
                    e.consume();
                }
            }
        });
    }

    private void toggle(TreePath path) {
        Object node = ((DefaultMutableTreeNode) path.getLastPathComponent()).getUserObject();
        if (node instanceof String host) {
            toggleHost(host);
        } else if (node instanceof EndpointTemplate t) {
            toggleEndpoint(t.key());
        }
    }

    /** Rebuilds the visible tree for the filter, keeping which hosts were open. */
    private void rebuild() {
        Set<String> open = new HashSet<>();
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath path = tree.getPathForRow(i);
            if (tree.isExpanded(path)
                    && ((DefaultMutableTreeNode) path.getLastPathComponent()).getUserObject() instanceof String h) {
                open.add(h);
            }
        }
        String needle = filter.getText().strip().toLowerCase(Locale.ROOT);
        treeRoot.removeAllChildren();
        int endpointsShown = 0;
        for (var entry : byHost.entrySet()) {
            boolean hostMatches = needle.isEmpty() || entry.getKey().toLowerCase(Locale.ROOT).contains(needle);
            DefaultMutableTreeNode hostNode = new DefaultMutableTreeNode(entry.getKey());
            for (EndpointTemplate t : entry.getValue()) {
                if (hostMatches || t.label().toLowerCase(Locale.ROOT).contains(needle)) {
                    hostNode.add(new DefaultMutableTreeNode(t));
                }
            }
            if (hostNode.getChildCount() > 0) {
                treeRoot.add(hostNode);
                endpointsShown += hostNode.getChildCount();
            }
        }
        treeModel.reload();
        boolean openAll = !needle.isEmpty() || endpointsShown <= 30;
        // Bounded: each expansion is an accessibility event into macOS, and a flood of them
        // on every keystroke can take Burp down.
        int budget = SpideyTab.MAX_AUTO_EXPAND;
        for (int i = 0; i < treeRoot.getChildCount() && budget > 0; i++) {
            DefaultMutableTreeNode hostNode = (DefaultMutableTreeNode) treeRoot.getChildAt(i);
            if (openAll || open.contains((String) hostNode.getUserObject())) {
                tree.expandPath(new TreePath(hostNode.getPath()));
                budget--;
            }
        }
        updateCount();
    }

    private void changed() {
        tree.repaint();
        updateCount();
    }

    private void updateCount() {
        int total = 0;
        int hostsOn = 0;
        for (List<EndpointTemplate> list : byHost.values()) {
            total += list.size();
            if (list.stream().anyMatch(t -> checked.contains(t.key()))) {
                hostsOn++;
            }
        }
        count.setText(checked.isEmpty()
                ? "Nothing selected - tick at least one endpoint."
                : checked.size() + " of " + total + " endpoints selected, on " + hostsOn + " of "
                + byHost.size() + (byHost.size() == 1 ? " host" : " hosts"));
    }

    /** A checkbox, the host or endpoint, and a quiet count. */
    private final class Renderer extends JPanel implements TreeCellRenderer {

        private final JCheckBox box = new JCheckBox();
        private final JLabel text = new JLabel();
        private final JLabel note = new Look.Muted("");

        Renderer() {
            super(new FlowLayout(FlowLayout.LEFT, 4, 0));
            setOpaque(false);
            box.setOpaque(false);
            add(box);
            add(text);
            add(note);
        }

        @Override
        public Component getTreeCellRendererComponent(JTree t, Object value, boolean selected, boolean expanded,
                                                      boolean leaf, int row, boolean hasFocus) {
            Object node = ((DefaultMutableTreeNode) value).getUserObject();
            text.setForeground(t.getForeground());
            if (node instanceof String host) {
                List<EndpointTemplate> list = byHost.getOrDefault(host, List.of());
                long on = list.stream().filter(e -> checked.contains(e.key())).count();
                box.setSelected(on > 0);
                text.setText(host);
                text.setFont(t.getFont().deriveFont(Font.BOLD));
                note.setText(on == list.size() ? "all " + list.size()
                        : on == 0 ? "none of " + list.size() : on + " of " + list.size());
            } else if (node instanceof EndpointTemplate e) {
                box.setSelected(checked.contains(e.key()));
                text.setText(e.label());
                text.setFont(t.getFont());
                note.setText(e.hitCount() + (e.hitCount() == 1 ? " hit" : " hits"));
            } else {
                box.setSelected(false);
                text.setText(String.valueOf(node));
                note.setText("");
            }
            return this;
        }
    }
}
