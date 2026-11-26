package com.ffffff.spidey.ui;

import com.ffffff.miner.task.TaskHandle;
import com.ffffff.spidey.SpideyContext;
import com.ffffff.spidey.model.ChecklistItem;
import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.Evidence;
import com.ffffff.spidey.model.ItemStatus;
import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.model.Surface;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.DefaultListModel;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.ListCellRenderer;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

/**
 * Everything about one checklist item, and the actions worth taking on it.
 *
 * <p>The panel is the bridge from "spidEy thinks you should test this" to actually testing
 * it. A checklist that only tells you what to do is a document; the copy button and the
 * Repeater handoff are what make it a tool, so they are given as much room as the prose.
 *
 * <p>Anything slow - asking the model, running the item - reports through the banner at the
 * top: a turning mark and a running clock while it works, a coloured outcome when it is done,
 * and a pointer back when it finished on an item the tester has since moved away from.
 */
public final class DetailPanel {

    private static final String NOTHING_SELECTED = "Select a checklist item";

    private final SpideyContext context;
    private final JPanel root = new JPanel(new BorderLayout());

    // Header
    private final JLabel title = new JLabel(NOTHING_SELECTED);
    private final JLabel emptyHint = new Look.Muted(
            "Pick a row to see its evidence, payloads and notes.");
    private final Look.Chip method = new Look.Chip();
    private final JLabel path = new JLabel(" ");
    private final JLabel where = new Look.Muted(" ");
    private final Look.Chip score = new Look.Chip();
    private final Look.Chip skill = new Look.Chip();
    private final Look.Chip origin = new Look.Chip();
    private final JLabel facts = new Look.Muted(" ");
    private final JPanel endpointRow = row();
    private final JPanel factsRow = row();

    // Body
    private final JPanel body = new JPanel(new GridBagLayout());
    private final NoticeBanner banner = new NoticeBanner("spidey.detail.feedback");
    private final JTextArea rationale = new JTextArea(2, 20);
    private final JTextPane evidence = new JTextPane();
    private final JLabel evidenceCount = new Look.Muted("");
    private final JLabel payloadCount = new Look.Muted("");
    private final JLabel payloadHint = new Look.Muted("double-click to copy");
    private final DefaultListModel<PayloadRow> payloadModel = new DefaultListModel<>();
    private final PayloadRenderer payloadRenderer = new PayloadRenderer();
    private final PayloadCard payloadCard = new PayloadCard();
    private JScrollPane cardScroll;
    /** The open item's per-payload results, as last read from the context. */
    private Map<String, com.ffffff.spidey.model.PayloadResult> currentResults = Map.of();
    private final JList<PayloadRow> payloads = new JList<>(payloadModel) {
        // Burp's theme pass can swap a list's renderer for its own, which printed each row's
        // toString(). Answering here means the list always paints with this one.
        @Override
        public ListCellRenderer<? super PayloadRow> getCellRenderer() {
            return payloadRenderer;
        }

        // Rows are as wide as the list, with long values cut short, so a row's status is never
        // scrolled out of sight to the right.
        @Override
        public boolean getScrollableTracksViewportWidth() {
            return true;
        }

        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getModel().getSize() == 0 && current != null) {
                var g2 = Look.smooth(g);
                g2.setColor(Look.muted());
                g2.setFont(getFont().deriveFont(Font.ITALIC));
                g2.drawString(context.selectedModel() == null
                                ? "No payloads for this test."
                                : "No payloads for this test - AI payloads can suggest some.",
                        10, 8 + g2.getFontMetrics().getAscent());
                g2.dispose();
            }
        }

        @Override
        public String getToolTipText(MouseEvent event) {
            int index = locationToIndex(event.getPoint());
            if (index < 0 || !getCellBounds(index, index).contains(event.getPoint())) {
                return null;
            }
            Payload payload = payloadModel.get(index).payload();
            return payload.note().isBlank() ? payload.value() : payload.value() + "  -  " + payload.note();
        }
    };
    private final JTextArea notes = new JTextArea(3, 20) {
        @Override
        protected void paintComponent(Graphics g) {
            super.paintComponent(g);
            if (getText().isEmpty() && !isFocusOwner() && isEnabled()) {
                var g2 = Look.smooth(g);
                g2.setColor(Look.muted());
                g2.setFont(getFont().deriveFont(Font.ITALIC));
                Insets in = getInsets();
                g2.drawString("Your notes on this item - saved as you type", in.left + 2,
                        in.top + g2.getFontMetrics().getAscent());
                g2.dispose();
            }
        }
    };

    // Actions
    private final JComboBox<ItemStatus> status = new JComboBox<>(ItemStatus.values());
    private final JButton copy = new JButton("Copy payload");
    private final JButton toRepeater = new JButton("Send to Repeater");
    private final JButton generatePayloads = new JButton("AI payloads");
    private final JButton runItem = new JButton("Run this item");

    private ChecklistItem current;
    /** Guards the status and notes listeners while the panel is being repopulated. */
    private boolean populating;
    private Consumer<String> onOpenItem = id -> {
    };

    // An AI payloads request in flight, if any.
    private String pendingItemId;
    private String pendingTitle = "";
    private String pendingModel = "";
    private boolean pendingThinking;
    private long pendingStarted;
    private TaskHandle pendingHandle;

    // A "Run this item" in flight, if any.
    private boolean attackRunning;
    private TaskHandle attackHandle;
    private String attackItemId;
    private long attackStarted;
    private String attackText = "";

    /** The latest outcome per item, shown when that item is open. */
    private final Map<String, Notice> notices = new HashMap<>();
    private final Map<String, String> titles = new HashMap<>();
    /** An item whose AI result arrived while the tester was looking at another one. */
    private String unseenItemId;

    private final Timer copiedFlash = new Timer(1600, e -> payloadHint.setText("double-click to copy"));

    record Notice(NoticeBanner.Kind kind, String text, String detail) {
    }

    /** Where AI payloads come from: the context in Burp, a stand-in in tests. */
    interface PayloadSource {
        TaskHandle request(ChecklistItem item, Consumer<SpideyContext.AiOutcome> done);
    }

    private PayloadSource payloadSource;

    /**
     * One row of the payload list.
     *
     * <p>The row carries its own text, so anything that falls back to {@code toString()} - an
     * accessibility reader, a test, a replaced renderer - reads {@code name → value}.
     */
    record PayloadRow(Payload payload) {

        @Override
        public String toString() {
            return payload.name().equals(payload.value())
                    ? payload.value()
                    : payload.name() + "  →  " + payload.value();
        }
    }

    public DetailPanel(SpideyContext context) {
        this.context = context;
        this.payloadSource = context::suggestPayloads;
        build();
        wire();
        show(null);
    }

    public Component component() {
        return root;
    }

    void usePayloadSource(PayloadSource source) {
        this.payloadSource = source;
    }

    /** Where the banner's "Open" goes: the tab selects that item. */
    public void setOnOpenItem(Consumer<String> open) {
        this.onOpenItem = open == null ? id -> {
        } : open;
    }

    // ------------------------------------------------------------------ construction

    private void build() {
        // Names are for tests that drive the real panel; Burp ignores them.
        title.setName("spidey.detail.title");
        banner.setName("spidey.detail.banner");
        evidence.setName("spidey.detail.evidence");
        payloads.setName("spidey.detail.payloads");
        generatePayloads.setName("spidey.detail.aiPayloads");

        title.setFont(Look.scaled(title.getFont(), 1.3f, Font.BOLD));
        path.setFont(Look.mono(path.getFont()));
        copiedFlash.setRepeats(false);

        endpointRow.add(method);
        endpointRow.add(path);
        endpointRow.add(where);
        factsRow.add(score);
        factsRow.add(origin);
        factsRow.add(skill);
        factsRow.add(facts);

        JPanel header = new JPanel();
        header.setLayout(new BoxLayout(header, BoxLayout.Y_AXIS));
        header.setBorder(BorderFactory.createEmptyBorder(10, 12, 4, 12));
        for (javax.swing.JComponent c : List.<javax.swing.JComponent>of(title, emptyHint, endpointRow, factsRow)) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            header.add(c);
            header.add(Box.createVerticalStrut(4));
        }

        rationale.setEditable(false);
        rationale.setLineWrap(true);
        rationale.setWrapStyleWord(true);
        rationale.setOpaque(false);
        rationale.setFont(Look.scaled(rationale.getFont(), 1.05f, Font.PLAIN));
        rationale.setBorder(BorderFactory.createEmptyBorder(2, 2, 2, 2));

        evidence.setEditable(false);
        evidence.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        payloads.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        javax.swing.ToolTipManager.sharedInstance().registerComponent(payloads);

        notes.setLineWrap(true);
        notes.setWrapStyleWord(true);
        notes.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));

        JScrollPane evidenceScroll = new JScrollPane(evidence);
        JScrollPane payloadScroll = new JScrollPane(payloads);
        JScrollPane notesScroll = new JScrollPane(notes);
        notesScroll.setPreferredSize(new Dimension(320, 80));
        notesScroll.setMinimumSize(new Dimension(100, 60));

        GridBagConstraints c = new GridBagConstraints();
        c.gridx = 0;
        c.weightx = 1;
        c.fill = GridBagConstraints.HORIZONTAL;
        c.insets = new Insets(4, 12, 4, 12);
        int y = 0;
        c.gridy = y++;
        body.add(banner, c);
        c.gridy = y++;
        body.add(rationale, c);

        c.gridy = y++;
        c.insets = new Insets(10, 12, 2, 12);
        body.add(section("Evidence", evidenceCount, null), c);
        c.gridy = y++;
        c.insets = new Insets(0, 12, 4, 12);
        c.fill = GridBagConstraints.BOTH;
        c.weighty = 0.18;
        body.add(evidenceScroll, c);

        c.gridy = y++;
        c.insets = new Insets(10, 12, 2, 12);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weighty = 0;
        body.add(section("Payloads", payloadCount, payloadHint), c);
        c.gridy = y++;
        c.insets = new Insets(0, 12, 4, 12);
        c.fill = GridBagConstraints.BOTH;
        c.weighty = 0.22;
        body.add(payloadScroll, c);

        // The selected payload, explained. Its own scroll so a long explanation never squeezes
        // the list above it.
        cardScroll = new JScrollPane(payloadCard);
        cardScroll.setName("spidey.payload.card");
        cardScroll.getVerticalScrollBar().setUnitIncrement(16);
        c.gridy = y++;
        c.insets = new Insets(4, 12, 4, 12);
        c.weighty = 0.6;
        body.add(cardScroll, c);

        c.gridy = y++;
        c.insets = new Insets(10, 12, 2, 12);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.weighty = 0;
        body.add(section("Notes", null, null), c);
        c.gridy = y;
        c.insets = new Insets(0, 12, 6, 12);
        c.fill = GridBagConstraints.BOTH;
        body.add(notesScroll, c);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 6));
        actions.add(new JLabel("Status:"));
        actions.add(status);
        actions.add(Box.createHorizontalStrut(8));
        copy.setToolTipText("Copy the selected payload (or double-click it)");
        actions.add(copy);
        toRepeater.setToolTipText("Open this endpoint's example request in Repeater");
        actions.add(toRepeater);
        actions.add(generatePayloads);
        actions.add(runItem);

        root.add(header, BorderLayout.NORTH);
        root.add(body, BorderLayout.CENTER);
        root.add(actions, BorderLayout.SOUTH);
        root.setPreferredSize(new Dimension(380, 400));
    }

    private static JPanel row() {
        JPanel row = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        row.setOpaque(false);
        return row;
    }

    /** A quiet section heading with an optional count and a hint on the right. */
    private static JPanel section(String name, JLabel count, JLabel hint) {
        JLabel label = new Look.Muted(name.toUpperCase(java.util.Locale.ROOT));
        label.setFont(Look.scaled(label.getFont(), 0.85f, Font.BOLD));
        JPanel left = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        left.setOpaque(false);
        left.add(label);
        if (count != null) {
            count.setFont(Look.scaled(count.getFont(), 0.85f, Font.PLAIN));
            left.add(count);
        }
        JPanel out = new JPanel(new BorderLayout());
        out.setOpaque(false);
        out.add(left, BorderLayout.WEST);
        if (hint != null) {
            hint.setFont(Look.scaled(hint.getFont(), 0.85f, Font.ITALIC));
            hint.setBorder(BorderFactory.createEmptyBorder(0, 0, 0, 4));
            out.add(hint, BorderLayout.EAST);
        }
        return out;
    }

    private void wire() {
        copy.addActionListener(e -> copySelected());
        payloads.addMouseListener(new MouseAdapter() {
            @Override
            public void mouseClicked(MouseEvent e) {
                if (e.getClickCount() == 2) {
                    copySelected();
                }
            }
        });
        payloads.addListSelectionListener(e -> {
            refreshButtons();
            if (!e.getValueIsAdjusting()) {
                updateCard();
            }
        });
        payloadCard.onVerdict((payload, verdict) -> {
            if (current != null) {
                context.markPayload(current.id(), payload, verdict);
            }
        });
        payloadCard.onOpenInRepeater((request, label) -> {
            if (current != null) {
                context.sendToRepeater(current, request, label);
            }
        });

        toRepeater.addActionListener(e -> {
            if (current != null) {
                context.sendToRepeater(current);
            }
        });

        runItem.addActionListener(e -> runCurrentItem());
        generatePayloads.addActionListener(e -> askForPayloads());

        status.addActionListener(e -> {
            if (!populating && current != null) {
                ItemStatus chosen = (ItemStatus) status.getSelectedItem();
                if (chosen != null && chosen != current.status()) {
                    context.setStatus(current.id(), chosen);
                }
            }
        });

        notes.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                flush();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                flush();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                flush();
            }

            private void flush() {
                if (!populating && current != null) {
                    context.setNotesQuietly(current.id(), notes.getText());
                }
            }
        });
        notes.addFocusListener(new java.awt.event.FocusAdapter() {
            @Override
            public void focusGained(java.awt.event.FocusEvent e) {
                notes.repaint();
            }

            @Override
            public void focusLost(java.awt.event.FocusEvent e) {
                notes.repaint();
            }
        });
    }

    // ------------------------------------------------------------------ showing an item

    /**
     * Repopulates for a selected item, or shows the empty state when nothing is selected.
     *
     * <p>Called again for the same item on every refresh - in live mode that is every few
     * seconds - so a re-show only touches what changed: the notes being typed keep their
     * caret, and the payload the tester picked stays picked.
     */
    public void show(ChecklistItem item) {
        populating = true;
        try {
            boolean sameItem = item != null && current != null && current.id().equals(item.id());
            this.current = item;
            boolean present = item != null;
            status.setEnabled(present);
            notes.setEnabled(present);
            emptyHint.setVisible(!present);
            endpointRow.setVisible(present);
            factsRow.setVisible(present);
            body.setVisible(present);

            if (!present) {
                title.setText(NOTHING_SELECTED);
                title.setToolTipText(null);
                payloadModel.clear();
                renderBanner();
                refreshButtons();
                return;
            }

            titles.put(item.id(), item.title());
            if (item.id().equals(unseenItemId)) {
                unseenItemId = null;
            }
            title.setText(item.title());
            title.setToolTipText(item.title());
            EndpointTemplate template = context.result().templatesByKey().get(item.endpointKey());
            if (template == null) {
                method.set("", Look.GRAY);
                path.setText("(endpoint no longer mapped)");
                where.setText(" ");
            } else {
                method.set(template.method(), Look.forMethod(template.method()));
                path.setText(template.templatePath());
                where.setText(template.host() + "  ·  " + template.hitCount()
                        + (template.hitCount() == 1 ? " hit" : " hits"));
            }
            score.set("score " + item.score(), Look.forScore(item.score()));
            skill.set(item.skillId(), Look.PURPLE);
            if (item.status() == ItemStatus.CONFIRMED) {
                origin.set("confirmed", Look.GREEN);
            } else if (item.origin() == com.ffffff.spidey.model.Origin.LLM) {
                origin.set("AI finding", Look.PURPLE);
            } else if (item.origin() == com.ffffff.spidey.model.Origin.SAFE_PROBE) {
                origin.set("probe", Look.BLUE);
            } else {
                origin.set("", Look.GRAY);
            }
            facts.setText(describeFacts(item));

            // An AI finding carries the model's quote inside its rationale; show it as evidence.
            String why = item.rationale();
            String quoted = "";
            int marker = why.indexOf(com.ffffff.spidey.llm.AiAnalyzer.EVIDENCE_MARKER);
            if (marker >= 0) {
                quoted = why.substring(marker + com.ffffff.spidey.llm.AiAnalyzer.EVIDENCE_MARKER.length()).strip();
                why = why.substring(0, marker);
            }
            setIfChanged(rationale, why);
            showEvidence(item, quoted);
            if (!(sameItem && notes.isFocusOwner())) {
                setIfChanged(notes, item.notes());
            }
            status.setSelectedItem(item.status());
            Map<String, com.ffffff.spidey.model.PayloadResult> fresh = context.payloadResults(item.id());
            boolean resultsChanged = !fresh.equals(currentResults);
            currentResults = fresh;
            payloadRenderer.results = fresh;
            showPayloads(item, sameItem);
            if (resultsChanged) {
                // Same payloads, new results - a run finished or a verdict was recorded.
                payloads.repaint();
                updateCard();
            }
            renderBanner();
            refreshButtons();
        } finally {
            populating = false;
        }
    }

    private void showPayloads(ChecklistItem item, boolean sameItem) {
        long fromAi = item.payloads().stream().filter(DetailPanel::isAi).count();
        payloadCount.setText(item.payloads().size() + (fromAi == 0 ? "" : "  ·  " + fromAi + " from AI"));

        List<Payload> shown = new ArrayList<>(payloadModel.size());
        for (int i = 0; i < payloadModel.size(); i++) {
            shown.add(payloadModel.get(i).payload());
        }
        if (sameItem && shown.equals(item.payloads())) {
            return;
        }
        PayloadRow picked = sameItem ? payloads.getSelectedValue() : null;
        payloadModel.clear();
        for (Payload payload : item.payloads()) {
            payloadModel.addElement(new PayloadRow(payload));
        }
        int keep = picked == null ? -1 : indexOfValue(picked.payload().value());
        if (keep >= 0) {
            payloads.setSelectedIndex(keep);
        } else if (!payloadModel.isEmpty()) {
            payloads.setSelectedIndex(0);
        }
    }

    /**
     * The conditions that fired, quoted - where in muted text, what matched in monospace.
     *
     * <p>Shown because a detector the tester cannot audit is a detector they will stop
     * trusting the first time it is wrong.
     */
    private void showEvidence(ChecklistItem item, String modelQuote) {
        Optional<Surface> surface = context.result().surfaces().stream()
                .filter(s -> s.id().equals(item.surfaceId()))
                .findFirst();
        List<Evidence> lines = surface.map(Surface::evidence).orElse(List.of());
        if (lines.isEmpty() && !modelQuote.isEmpty()) {
            lines = List.of(new Evidence("", "model quoted", modelQuote, -1, -1));
        }
        evidenceCount.setText(lines.isEmpty() ? "" : String.valueOf(lines.size()));
        Optional<com.ffffff.spidey.model.HttpExchange> seen = context.exemplarFor(item.endpointKey());

        // Rebuilt only when what it shows changed, so a live refresh does not reset the scroll.
        String key = item.id() + "|" + lines.hashCode() + "|" + seen.map(e -> e.id()).orElse("");
        if (key.equals(evidenceKey)) {
            return;
        }
        evidenceKey = key;

        StyledDocument doc = evidence.getStyledDocument();
        SimpleAttributeSet label = new SimpleAttributeSet();
        StyleConstants.setForeground(label, Look.muted());
        SimpleAttributeSet value = new SimpleAttributeSet();
        StyleConstants.setFontFamily(value, Font.MONOSPACED);
        StyleConstants.setForeground(value, Look.foreground());
        SimpleAttributeSet around = new SimpleAttributeSet(value);
        StyleConstants.setForeground(around, Look.mix(Look.foreground(), Look.background(), 0.6));
        SimpleAttributeSet hit = new SimpleAttributeSet(value);
        StyleConstants.setBackground(hit, Look.tint(Look.AMBER));
        StyleConstants.setForeground(hit, Look.ink(Look.AMBER));
        StyleConstants.setBold(hit, true);

        try {
            doc.remove(0, doc.getLength());
            if (lines.isEmpty()) {
                doc.insertString(0, "No evidence was recorded for this item.", label);
            }
            for (int i = 0; i < lines.size(); i++) {
                Evidence e = lines.get(i);
                doc.insertString(doc.getLength(), evidenceLabel(e.where()) + "\t", label);
                String[] parts = inContext(e);
                if (parts == null) {
                    doc.insertString(doc.getLength(), readable(e.snippet()), value);
                } else {
                    doc.insertString(doc.getLength(), parts[0], around);
                    doc.insertString(doc.getLength(), parts[1], hit);
                    doc.insertString(doc.getLength(), parts[2], around);
                }
                doc.insertString(doc.getLength(), i + 1 < lines.size() ? "\n" : "", value);
            }
            if (seen.isPresent()) {
                var e = seen.get();
                doc.insertString(doc.getLength(), "\n\nSeen in\t", label);
                doc.insertString(doc.getLength(), e.method() + " " + e.pathAndQuery(), value);
                String response = "  →  " + (e.status() == 0 ? "no response" : String.valueOf(e.status()))
                        + (e.responseContentType().isBlank() ? "" : "  ·  " + e.responseContentType().split(";")[0])
                        + "  ·  " + e.responseLength() + " B";
                doc.insertString(doc.getLength(), response, around);
            }
            int column = evidence.getFontMetrics(evidence.getFont()).stringWidth("Response header") + 28;
            SimpleAttributeSet paragraph = new SimpleAttributeSet();
            StyleConstants.setTabSet(paragraph, new javax.swing.text.TabSet(
                    new javax.swing.text.TabStop[]{new javax.swing.text.TabStop(column)}));
            StyleConstants.setSpaceBelow(paragraph, 3f);
            doc.setParagraphAttributes(0, doc.getLength(), paragraph, false);
        } catch (BadLocationException impossible) {
            evidence.setText(String.valueOf(lines));
        }
        evidence.setCaretPosition(0);
    }

    /** Set when the evidence pane was last filled, so an unchanged re-show skips the rebuild. */
    private String evidenceKey = "";

    /** The detector's name for where it looked, in words. */
    static String evidenceLabel(String where) {
        return switch (where) {
            case "request-line" -> "Request line";
            case "request-parameter" -> "Parameter";
            case "request-header" -> "Request header";
            case "request-body" -> "Request body";
            case "request-json-field" -> "JSON field";
            case "response-header" -> "Response header";
            case "response-body" -> "Response body";
            case "status-line" -> "Status";
            case "endpoint" -> "Endpoint";
            case "model quoted" -> "Model quoted";
            default -> where.isEmpty() ? "Matched" : Character.toUpperCase(where.charAt(0))
                    + where.substring(1).replace('-', ' ');
        };
    }

    /** {@code state-changing = true} as {@code state-changing: yes}. */
    static String readable(String snippet) {
        if (snippet.endsWith(" = true")) {
            return snippet.substring(0, snippet.length() - 7) + ": yes";
        }
        if (snippet.endsWith(" = false")) {
            return snippet.substring(0, snippet.length() - 8) + ": no";
        }
        return snippet;
    }

    /**
     * A body match with the text around it - before, match, after - or null when the offsets
     * cannot be trusted (no exchange, a truncated body, a header match).
     */
    private String[] inContext(Evidence e) {
        boolean body = e.where().equals("response-body") || e.where().equals("request-body");
        if (!body || e.end() <= e.start()) {
            return null;
        }
        var exchange = context.exchange(e.exchangeId()).orElse(null);
        if (exchange == null) {
            return null;
        }
        String text = e.where().equals("response-body") ? exchange.responseBody() : exchange.requestBody();
        if (e.end() > text.length()) {
            return null;
        }
        int from = Math.max(0, e.start() - 48);
        int to = Math.min(text.length(), e.end() + 48);
        String match = flat(text.substring(e.start(), e.end()));
        if (match.length() > 160) {
            match = match.substring(0, 159) + "…";
        }
        return new String[]{
                (from > 0 ? "…" : "") + flat(text.substring(from, e.start())),
                match,
                flat(text.substring(e.end(), to)) + (to < text.length() ? "…" : "")};
    }

    private static String flat(String text) {
        StringBuilder out = new StringBuilder(text.length());
        boolean space = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isWhitespace(c)) {
                if (!space) {
                    out.append(' ');
                }
                space = true;
            } else {
                out.append(c);
                space = false;
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ AI payloads

    private void askForPayloads() {
        if (current == null || pendingItemId != null) {
            return;
        }
        ChecklistItem target = current;
        var model = context.selectedModel();
        pendingItemId = target.id();
        pendingTitle = target.title();
        pendingModel = model == null ? "the model" : model.id();
        pendingThinking = model != null && model.thinking();
        pendingStarted = System.nanoTime();
        notices.remove(target.id());
        TaskHandle handle = payloadSource.request(target, outcome ->
                SwingUtilities.invokeLater(() -> payloadsFinished(target.id(), outcome)));
        // A refusal (no model, endpoint gone) returns no handle; its outcome is already queued.
        pendingHandle = handle;
        renderBanner();
        refreshButtons();
    }

    /** Called on the EDT when an AI payloads request has finished, however it finished. */
    private void payloadsFinished(String itemId, SpideyContext.AiOutcome outcome) {
        long took = (System.nanoTime() - pendingStarted) / 1_000_000_000L;
        boolean ran = itemId.equals(pendingItemId) && pendingHandle != null;
        if (itemId.equals(pendingItemId)) {
            pendingItemId = null;
            pendingHandle = null;
        }
        NoticeBanner.Kind kind = switch (outcome.kind()) {
            case ADDED -> NoticeBanner.Kind.SUCCESS;
            case NOTHING -> NoticeBanner.Kind.NOTICE;
            case PROBLEM -> NoticeBanner.Kind.PROBLEM;
            case CANCELLED -> NoticeBanner.Kind.NEUTRAL;
        };
        notices.put(itemId, new Notice(kind, outcome.message(), ran ? "took " + took + " s" : ""));

        boolean here = current != null && current.id().equals(itemId);
        if (here && outcome.kind() == SpideyContext.AiOutcome.Kind.ADDED) {
            // The refresh carrying the new payloads ran just before this; point at the first.
            for (int i = 0; i < payloadModel.size(); i++) {
                if (isAi(payloadModel.get(i).payload())) {
                    payloads.setSelectedIndex(i);
                    payloads.ensureIndexIsVisible(i);
                    break;
                }
            }
        } else if (!here && ran) {
            unseenItemId = itemId;
        }
        renderBanner();
        refreshButtons();
    }

    private void cancelPending() {
        if (pendingHandle != null) {
            pendingHandle.cancel();
        }
    }

    // ------------------------------------------------------------------ the banner

    /** Decides what the banner says for the item on screen, most urgent first. */
    private void renderBanner() {
        if (current == null) {
            banner.clear();
            return;
        }
        String id = current.id();
        if (attackBusy() && id.equals(attackItemId)) {
            banner.busy("Running this item…", attackText, attackStarted, "Stop", e -> {
                if (attackHandle != null) {
                    attackHandle.cancel();
                }
            });
            return;
        }
        if (pendingItemId != null && pendingHandle != null) {
            String hint = pendingThinking ? "thinking models can take a minute or more" : "";
            if (pendingItemId.equals(id)) {
                banner.busy("Asking " + pendingModel + " for payloads…", hint, pendingStarted,
                        "Cancel", e -> cancelPending());
            } else {
                String other = pendingItemId;
                banner.busy("Asking " + pendingModel + " for payloads on “" + shorten(pendingTitle)
                        + "”…", hint, pendingStarted, "Open", e -> onOpenItem.accept(other));
            }
            return;
        }
        if (unseenItemId != null && !unseenItemId.equals(id) && notices.containsKey(unseenItemId)) {
            String other = unseenItemId;
            Notice notice = notices.get(other);
            String headline = switch (notice.kind()) {
                case SUCCESS -> "AI payloads ready for";
                case PROBLEM -> "AI payloads failed for";
                case NEUTRAL -> "AI payloads stopped for";
                default -> "AI payloads finished for";
            };
            banner.show(notice.kind(), headline + " “" + shorten(titles.get(other)) + "”",
                    notice.text(), "Open", e -> onOpenItem.accept(other), e -> {
                        unseenItemId = null;
                        renderBanner();
                    });
            return;
        }
        Notice notice = notices.get(id);
        if (notice != null) {
            banner.show(notice.kind(), notice.text(), notice.detail(), null, null, e -> {
                notices.remove(id);
                renderBanner();
            });
            return;
        }
        banner.clear();
    }

    private static String shorten(String text) {
        if (text == null) {
            return "";
        }
        return text.length() <= 48 ? text : text.substring(0, 47) + "…";
    }

    // ------------------------------------------------------------------ buttons

    private void refreshButtons() {
        boolean present = current != null;
        copy.setEnabled(present && payloads.getSelectedValue() != null);
        toRepeater.setEnabled(present);

        boolean busy = pendingItemId != null && pendingHandle != null;
        var model = context.selectedModel();
        generatePayloads.setEnabled(present && !busy && model != null);
        generatePayloads.setText(busy ? "Thinking…" : "AI payloads");
        generatePayloads.setToolTipText(model == null
                ? "Pick a local model in the AI row first"
                : busy ? "Waiting for the model to answer on “" + shorten(pendingTitle) + "”"
                : "Ask " + model.id() + " for payloads adapted to this endpoint");

        boolean attack = context.mode().allowsAttacks();
        runItem.setEnabled(present && !attackBusy() && attack);
        runItem.setToolTipText(attack
                ? "Fire this item's payloads at this endpoint, after showing you what will be sent"
                : "Switch Mode to Attack to run items");
    }

    private boolean attackBusy() {
        return attackRunning && (attackHandle == null || !attackHandle.state().isTerminal());
    }

    private void copySelected() {
        PayloadRow selected = payloads.getSelectedValue();
        if (selected == null) {
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard()
                .setContents(new StringSelection(selected.payload().value()), null);
        payloadHint.setText("copied to clipboard");
        copiedFlash.restart();
    }

    // ------------------------------------------------------------------ running an item

    /**
     * Plans, previews, confirms, then runs.
     *
     * <p>The confirmation is not a nag. It shows the literal requests, so the decision to send
     * them is made with the same information the target will receive - which is the whole
     * difference between a tool that can be used on a client system and one that cannot.
     */
    private void runCurrentItem() {
        if (current == null) {
            return;
        }
        ChecklistItem target = current;
        com.ffffff.spidey.probe.AttackPlanner.Plan plan = context.planAttack(target);

        if (plan.isEmpty()) {
            javax.swing.JOptionPane.showMessageDialog(root,
                    (plan.warning().isBlank() ? "Nothing to send for this item." : plan.warning())
                            + "\n\nSelect a payload to see How to try it by hand.",
                    "Nothing to run", javax.swing.JOptionPane.INFORMATION_MESSAGE);
            return;
        }

        // Scope is checked before asking, not discovered after: the runner refuses anything
        // outside Burp's target scope, and a confirmation for requests that will all be
        // refused is a question with no real answer.
        if (!context.inScope(target)) {
            String origin = context.targetOf(target);
            Object[] options = {"Add " + origin + " to scope", "Cancel"};
            int pick = javax.swing.JOptionPane.showOptionDialog(root,
                    origin + " is not in Burp's target scope.\n\n"
                            + "spidEy only sends requests to in-scope targets, so this run would send nothing.\n"
                            + "Add it only if you are authorised to test it.",
                    "Target not in scope", javax.swing.JOptionPane.DEFAULT_OPTION,
                    javax.swing.JOptionPane.WARNING_MESSAGE, null, options, options[1]);
            if (pick != 0) {
                return;
            }
            if (!context.addToScope(origin) || !context.inScope(target)) {
                javax.swing.JOptionPane.showMessageDialog(root,
                        "Burp did not accept " + origin + " into scope. Add it under Target > Scope and run again.",
                        "Still out of scope", javax.swing.JOptionPane.WARNING_MESSAGE);
                return;
            }
        }

        StringBuilder preview = new StringBuilder();
        long destructive = plan.requests().stream()
                .filter(r -> r.reason().contains(com.ffffff.spidey.probe.AttackPlanner.DESTRUCTIVE)).count();
        if (destructive > 0) {
            preview.append("WARNING: ").append(destructive).append(" request(s) marked ! carry payloads that can")
                    .append(" change or delete data. Run them only against objects you own.\n\n");
        }
        preview.append("Baseline (no payload):\n  ").append(plan.baseline().summary()).append("\n\n");
        preview.append(plan.size()).append(" payload request(s):\n");
        for (var request : plan.requests()) {
            boolean marked = request.reason().contains(com.ffffff.spidey.probe.AttackPlanner.DESTRUCTIVE);
            preview.append(marked ? "! " : "  ").append(request.summary());
            if (!request.body().isEmpty()) {
                preview.append("   body: ").append(request.body());
            }
            // Headers the payload changed - for a header payload they are the whole request.
            for (var header : request.headers().entrySet()) {
                String before = null;
                for (var original : plan.baseline().headers().entrySet()) {
                    if (original.getKey().equalsIgnoreCase(header.getKey())) {
                        before = original.getValue();
                    }
                }
                if (!header.getValue().equals(before)) {
                    preview.append("\n      ").append(header.getKey()).append(": ").append(header.getValue());
                }
            }
            preview.append('\n');
        }
        if (!plan.warning().isBlank()) {
            preview.append('\n').append(plan.warning()).append('\n');
        }

        int choice = javax.swing.JOptionPane.showConfirmDialog(root,
                SpideyTab.buildPreviewPane(preview.toString()),
                "Send " + (plan.size() + 1) + " requests to " + target.endpointKey().substring(0, 8) + "?",
                javax.swing.JOptionPane.OK_CANCEL_OPTION,
                javax.swing.JOptionPane.WARNING_MESSAGE);
        if (choice != javax.swing.JOptionPane.OK_OPTION) {
            return;
        }

        attackRunning = true;
        attackItemId = target.id();
        attackStarted = System.nanoTime();
        attackText = "sending " + (plan.size() + 1) + " requests";
        notices.remove(target.id());
        var handle = context.runAttack(target, plan,
                message -> SwingUtilities.invokeLater(() -> {
                    attackText = message;
                    if (attackBusy()) {
                        renderBanner();
                    }
                }),
                outcome -> SwingUtilities.invokeLater(() -> {
                    attackRunning = false;
                    long took = (System.nanoTime() - attackStarted) / 1_000_000_000L;
                    int differed = outcome.interesting().size();
                    if (outcome.sent() == 0) {
                        // Nothing went out - say why, at the volume of a problem, not a result.
                        notices.put(target.id(), new Notice(NoticeBanner.Kind.PROBLEM, "Nothing was sent",
                                outcome.note().isBlank() ? outcome.refused() + " refused, " + outcome.failed()
                                        + " failed" : outcome.note()));
                    } else {
                        var results = context.payloadResults(target.id()).values();
                        long payloadsDiffered = results.stream()
                                .filter(r -> r.run() == com.ffffff.spidey.model.PayloadResult.Run.DIFFERED).count();
                        long payloadsSame = results.stream()
                                .filter(r -> r.run() == com.ffffff.spidey.model.PayloadResult.Run.NO_EFFECT).count();
                        long payloadsFailed = results.stream()
                                .filter(r -> r.run() == com.ffffff.spidey.model.PayloadResult.Run.FAILED).count();
                        NoticeBanner.Kind kind = outcome.failed() > 0 ? NoticeBanner.Kind.PROBLEM
                                : differed > 0 ? NoticeBanner.Kind.NOTICE : NoticeBanner.Kind.NEUTRAL;
                        notices.put(target.id(), new Notice(kind, "Run finished: " + payloadsDiffered + " payload"
                                + (payloadsDiffered == 1 ? "" : "s") + " differed, " + payloadsSame + " had no effect"
                                + (payloadsFailed > 0 ? ", " + payloadsFailed + " not sent" : ""),
                                differed > 0
                                        ? "Each payload now shows its result - review the ones that differed and"
                                        + " mark them Confirmed or False positive. Took " + took + " s."
                                        : outcome.sent() + " requests, took " + took + " s  ·  details in the results window"));
                    }
                    renderBanner();
                    refreshButtons();
                    showResults(target, outcome);
                }));
        attackHandle = handle;
        if (handle == null) {
            attackRunning = false;
        }
        renderBanner();
        refreshButtons();
    }

    /** Shows what came back, with the rows that differed from baseline first. */
    private void showResults(ChecklistItem item, com.ffffff.spidey.runner.AttackRunner.Result outcome) {
        StringBuilder out = new StringBuilder();
        out.append(item.title()).append('\n');
        out.append(outcome.sent()).append(" sent, ").append(outcome.refused()).append(" refused, ")
                .append(outcome.failed()).append(" failed\n");
        out.append(outcome.note()).append("\n\n");

        var interesting = outcome.interesting();
        if (!interesting.isEmpty()) {
            out.append("DIFFERED FROM BASELINE\n");
            for (var row : interesting) {
                out.append("  ").append(row.status()).append("  ").append(row.request().reason())
                        .append("\n      ").append(row.verdict().summary()).append('\n');
            }
            out.append('\n');
        }
        out.append("ALL RESULTS\n");
        for (var row : outcome.rows()) {
            out.append("  ").append(row.status()).append("  ").append(row.length()).append(" B  ")
                    .append(row.millis()).append(" ms  ").append(row.request().reason()).append('\n');
        }

        javax.swing.JOptionPane.showMessageDialog(root,
                SpideyTab.buildPreviewPane(out.toString()),
                "Results: " + item.title(), javax.swing.JOptionPane.INFORMATION_MESSAGE);
    }

    // ------------------------------------------------------------------ helpers

    private static String describeFacts(ChecklistItem item) {
        StringBuilder out = new StringBuilder();
        out.append("impact ").append(item.impact()).append("  ·  effort ").append(item.effort());
        if (!item.owaspTags().isEmpty()) {
            out.append("  ·  ").append(String.join(", ", item.owaspTags()));
        }
        return out.toString();
    }

    /** Explains the selected payload in the card under the list. */
    private void updateCard() {
        PayloadRow row = payloads.getSelectedValue();
        if (current == null || row == null) {
            payloadCard.clear();
            return;
        }
        com.ffffff.spidey.probe.AttackPlanner.Plan plan;
        try {
            plan = context.planPayload(current, row.payload());
        } catch (RuntimeException e) {
            // Without a plan the card still explains the payload; it just cannot preview it.
            plan = null;
        }
        payloadCard.show(row.payload(),
                com.ffffff.spidey.probe.PayloadGuide.explain(current, row.payload(), plan),
                com.ffffff.spidey.model.PayloadResult.lookup(currentResults, row.payload()));
        // A new payload is read from the top. Queued, so it runs after the layout the new
        // content triggers - which is what used to leave the card scrolled halfway down.
        SwingUtilities.invokeLater(() -> cardScroll.getViewport().setViewPosition(new java.awt.Point(0, 0)));
    }

    private static boolean isAi(Payload payload) {
        return payload.name().startsWith(Payload.MODEL_PREFIX);
    }

    private int indexOfValue(String value) {
        for (int i = 0; i < payloadModel.size(); i++) {
            if (payloadModel.get(i).payload().value().equals(value)) {
                return i;
            }
        }
        return -1;
    }

    private static void setIfChanged(JTextArea area, String text) {
        if (!area.getText().equals(text)) {
            area.setText(text);
        }
    }

    /**
     * One payload row: an AI or destructive badge, the name quietly, the value in monospace,
     * and the reason - the model's "why" - trailing in muted text.
     *
     * <p>Painted directly rather than assembled from labels: a renderer made of nested panels
     * depends on being laid out inside the list, and when that does not happen the rows come
     * out blank. One component that draws its own text has nothing to go wrong.
     */
    private static final class PayloadRenderer extends javax.swing.JComponent
            implements ListCellRenderer<PayloadRow> {

        private Payload payload = Payload.of("", "");
        private boolean selected;
        /** The open item's results by payload value; set by the panel. */
        Map<String, com.ffffff.spidey.model.PayloadResult> results = Map.of();
        private Color bg = Color.WHITE;
        private Color fg = Color.BLACK;

        @Override
        public Component getListCellRendererComponent(JList<? extends PayloadRow> list, PayloadRow row,
                                                      int index, boolean isSelected, boolean focused) {
            payload = row.payload();
            selected = isSelected;
            bg = isSelected ? list.getSelectionBackground() : list.getBackground();
            fg = isSelected ? list.getSelectionForeground() : list.getForeground();
            setFont(list.getFont());
            return this;
        }

        @Override
        public Dimension getPreferredSize() {
            java.awt.FontMetrics plain = getFontMetrics(getFont());
            java.awt.FontMetrics mono = getFontMetrics(Look.mono(getFont()));
            int width = 16 + plain.stringWidth(payload.name()) + mono.stringWidth(payload.value())
                    + plain.stringWidth(payload.note()) + 80;
            return new Dimension(width, Math.max(plain.getHeight(), mono.getHeight()) + 8);
        }

        @Override
        protected void paintComponent(Graphics g) {
            java.awt.Graphics2D g2 = Look.smooth(g);
            g2.setRenderingHint(java.awt.RenderingHints.KEY_TEXT_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
            g2.setColor(bg);
            g2.fillRect(0, 0, getWidth(), getHeight());
            Color quiet = Look.mix(fg, bg, selected ? 0.75 : 0.6);
            Font base = getFont();
            Font mono = Look.mono(base);
            java.awt.FontMetrics fm = g2.getFontMetrics(base);
            int baseline = (getHeight() + fm.getAscent() - fm.getDescent()) / 2;
            int right = getWidth() - 8;
            int x = 8;

            // The result: a stripe down the row's edge and a label at the front, so the list reads
            // at a glance and the label is never off to the side.
            com.ffffff.spidey.model.PayloadResult result =
                    com.ffffff.spidey.model.PayloadResult.lookup(results, payload);
            boolean hasResult = result != null && !result.label().isEmpty();
            if (hasResult) {
                g2.setColor(Look.forResult(result));
                g2.fillRect(0, 0, 4, getHeight());
            }

            boolean ai = isAi(payload);
            String badge = ai ? "AI" : payload.destructive() ? "destructive" : "";
            if (!badge.isEmpty()) {
                Color accent = ai ? Look.PURPLE : Look.ORANGE;
                Font small = Look.scaled(base, 0.82f, Font.BOLD);
                java.awt.FontMetrics sm = g2.getFontMetrics(small);
                int w = sm.stringWidth(badge) + 12;
                int h = sm.getHeight() + 2;
                int top = (getHeight() - h) / 2;
                g2.setColor(selected ? Look.mix(accent, bg, 0.45) : Look.tint(accent));
                g2.fillRoundRect(x, top, w, h, h, h);
                g2.setColor(selected ? fg : Look.ink(accent));
                g2.setFont(small);
                g2.drawString(badge, x + 6, top + (h + sm.getAscent() - sm.getDescent()) / 2);
                x += w + 8;
            }

            if (hasResult) {
                Color accent = Look.forResult(result);
                Font small = Look.scaled(base, 0.82f, Font.BOLD);
                java.awt.FontMetrics sm = g2.getFontMetrics(small);
                String text = result.label();
                int w = sm.stringWidth(text) + 14;
                int h = sm.getHeight() + 2;
                int top = (getHeight() - h) / 2;
                g2.setColor(selected ? Look.mix(accent, bg, 0.45) : Look.tint(accent));
                g2.fillRoundRect(x, top, w, h, h, h);
                g2.setColor(selected ? fg : Look.ink(accent));
                g2.setFont(small);
                g2.drawString(text, x + 7, top + (h + sm.getAscent() - sm.getDescent()) / 2);
                x += w + 8;
            }

            boolean bare = payload.name().equals(payload.value());
            if (!bare) {
                String name = ai ? payload.name().substring(Payload.MODEL_PREFIX.length()) : payload.name();
                x = draw(g2, name + "  →  ", base, quiet, x, baseline, right);
            }
            x = draw(g2, payload.value(), mono, fg, x, baseline, right);
            if (!payload.note().isBlank()) {
                draw(g2, "   " + payload.note(), base.deriveFont(Font.ITALIC), quiet, x, baseline, right);
            }
            g2.dispose();
        }

        /** Draws text up to {@code right}, ending in an ellipsis if it does not fit. */
        private static int draw(java.awt.Graphics2D g2, String text, Font font, Color color,
                                int x, int baseline, int right) {
            if (x >= right || text.isEmpty()) {
                return x;
            }
            g2.setFont(font);
            g2.setColor(color);
            java.awt.FontMetrics fm = g2.getFontMetrics();
            String shown = text;
            if (x + fm.stringWidth(shown) > right) {
                int end = shown.length();
                while (end > 0 && x + fm.stringWidth(shown.substring(0, end) + "…") > right) {
                    end--;
                }
                shown = shown.substring(0, end) + "…";
            }
            g2.drawString(shown, x, baseline);
            return x + fm.stringWidth(shown);
        }
    }
}
