package com.ffffff.spidey.ui;

import com.ffffff.spidey.model.Payload;
import com.ffffff.spidey.probe.PayloadGuide;
import com.ffffff.spidey.probe.ProbeRequest;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.Scrollable;
import javax.swing.Timer;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.util.function.BiConsumer;

/**
 * The selected payload, explained: what it is, where it goes, what the request looks like
 * with it in place, why it is worth trying, what would mean it worked, and how to try it.
 *
 * <p>The before-and-after is the centre of it. It is the observed request and the planned one
 * with the changed span highlighted, so "what do I change" is answered by pointing rather
 * than by description.
 */
final class PayloadCard extends JPanel implements Scrollable {

    private final JLabel heading = new JLabel(" ");
    private final Look.Chip badge = new Look.Chip();
    private final Look.Chip resultChip = new Look.Chip();
    private final JLabel resultLine = new JLabel(" ");
    private final JTextArea positions = new JTextArea();
    private final javax.swing.JToggleButton works = new javax.swing.JToggleButton("Confirmed");
    private final javax.swing.JToggleButton doesNotWork = new javax.swing.JToggleButton("Doesn't work");
    private final javax.swing.JToggleButton falsePositive = new javax.swing.JToggleButton("False positive");
    private final JButton clearVerdict = new JButton("Clear");
    private final JPanel resultBlock = new JPanel();
    private java.util.function.BiConsumer<Payload, com.ffffff.spidey.model.PayloadResult.Verdict> verdictAction =
            (value, verdict) -> {
            };
    private final Block value = new Block("Value", true, "spidey.payload.value");
    private final Block decoded = new Block("Decoded", true, "spidey.payload.decoded");
    private final Block where = new Block("Where it goes", false, "spidey.payload.where");
    private final JTextPane change = new JTextPane();
    private final JPanel changeBlock = new JPanel(new BorderLayout(0, 3));
    private final Block why = new Block("Why", false, "spidey.payload.why");
    private final Block expect = new Block("What to look for", false, "spidey.payload.expect");
    private final Block steps = new Block("How to try it", false, "spidey.payload.steps");
    private final JButton copyValue = new JButton("Copy value");
    private final JButton copyDecoded = new JButton("Copy decoded");
    private final JButton openInRepeater = new JButton("Open in Repeater");
    private final JLabel done = new Look.Muted(" ");
    private final Timer doneFade = new Timer(2000, e -> done.setText(" "));

    private PayloadGuide.Explanation current;
    private Payload payload;
    private BiConsumer<ProbeRequest, String> repeater = (request, label) -> {
    };

    PayloadCard() {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setBorder(BorderFactory.createEmptyBorder(8, 10, 10, 10));
        doneFade.setRepeats(false);

        heading.setFont(Look.scaled(heading.getFont(), 1.05f, Font.BOLD));
        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        top.setOpaque(false);
        top.add(badge);
        top.add(heading);

        change.setName("spidey.payload.change");
        change.setEditable(false);
        change.setFont(Look.mono(change.getFont()));
        change.setBorder(BorderFactory.createEmptyBorder(6, 8, 6, 8));
        changeBlock.setOpaque(false);
        changeBlock.add(Block.label("What changes in the request"), BorderLayout.NORTH);
        changeBlock.add(change, BorderLayout.CENTER);

        openInRepeater.setName("spidey.payload.repeater");
        openInRepeater.setToolTipText("Opens the observed request with this payload in place."
                + " Nothing is sent until you press Send in Repeater.");
        copyValue.addActionListener(e -> copy(current == null ? "" : current.value(), "Value copied"));
        copyDecoded.addActionListener(e -> copy(current == null ? "" : current.decoded(), "Decoded value copied"));
        openInRepeater.addActionListener(e -> {
            if (current != null && current.hasRequest()) {
                repeater.accept(current.request(), payload == null ? "payload" : payload.name());
                flash("Opened in Repeater - press Send there when ready");
            }
        });
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        buttons.setOpaque(false);
        buttons.add(openInRepeater);
        buttons.add(copyValue);
        buttons.add(copyDecoded);
        buttons.add(done);

        buildResultBlock();
        for (JComponent c : new JComponent[]{top, resultBlock, value, decoded, where, changeBlock, why, expect, steps,
                buttons}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            add(c);
            add(Box.createVerticalStrut(8));
        }
        clear();
        // Read-only text: filling it must not scroll the card to wherever its caret ends up.
        for (javax.swing.text.JTextComponent text : new javax.swing.text.JTextComponent[]{change, positions,
                value.text, decoded.text, where.text, why.text, expect.text, steps.text}) {
            if (text.getCaret() instanceof javax.swing.text.DefaultCaret caret) {
                caret.setUpdatePolicy(javax.swing.text.DefaultCaret.NEVER_UPDATE);
            }
        }
    }

    /**
     * The result block: what the last run saw, one line per place, and the tester's call.
     *
     * <p>A run can only report "differed"; whether that is a vulnerability or a false positive -
     * a server echoing a filename back, say - is the tester's to record, here, per payload.
     */
    private void buildResultBlock() {
        resultBlock.setLayout(new BoxLayout(resultBlock, BoxLayout.Y_AXIS));
        resultBlock.setOpaque(false);
        resultLine.setName("spidey.payload.result");
        positions.setName("spidey.payload.positions");
        positions.setEditable(false);
        positions.setOpaque(false);
        positions.setLineWrap(true);
        positions.setWrapStyleWord(false);
        positions.setFont(Look.mono(positions.getFont()).deriveFont(positions.getFont().getSize2D() * 0.92f));
        works.setName("spidey.payload.works");
        doesNotWork.setName("spidey.payload.doesNotWork");
        falsePositive.setName("spidey.payload.falsePositive");
        works.setToolTipText("You saw this payload work - confirms the item and lists it in Findings");
        doesNotWork.setToolTipText("Tried it: the target handled it correctly");
        falsePositive.setToolTipText("The response differed, but not because of a vulnerability");
        works.addActionListener(e -> decide(com.ffffff.spidey.model.PayloadResult.Verdict.WORKS));
        doesNotWork.addActionListener(e -> decide(com.ffffff.spidey.model.PayloadResult.Verdict.DOES_NOT_WORK));
        falsePositive.addActionListener(e -> decide(com.ffffff.spidey.model.PayloadResult.Verdict.FALSE_POSITIVE));
        clearVerdict.addActionListener(e -> decide(null));

        JPanel line = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        line.setOpaque(false);
        line.add(resultChip);
        line.add(resultLine);
        JPanel decide = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        decide.setOpaque(false);
        decide.add(new Look.Muted("Your verdict:"));
        decide.add(works);
        decide.add(doesNotWork);
        decide.add(falsePositive);
        decide.add(clearVerdict);
        for (JComponent c : new JComponent[]{Block.label("Result"), line, positions, decide}) {
            c.setAlignmentX(Component.LEFT_ALIGNMENT);
            resultBlock.add(c);
            resultBlock.add(Box.createVerticalStrut(4));
        }
    }

    private void decide(com.ffffff.spidey.model.PayloadResult.Verdict verdict) {
        if (payload != null) {
            verdictAction.accept(payload, verdict);
        }
    }

    /** Where a verdict goes: the item's results, for this payload. */
    void onVerdict(java.util.function.BiConsumer<Payload, com.ffffff.spidey.model.PayloadResult.Verdict> action) {
        this.verdictAction = action == null ? (v, d) -> {
        } : action;
    }

    private void showResult(com.ffffff.spidey.model.PayloadResult result) {
        var verdict = result == null ? null : result.verdict();
        works.setSelected(verdict == com.ffffff.spidey.model.PayloadResult.Verdict.WORKS);
        doesNotWork.setSelected(verdict == com.ffffff.spidey.model.PayloadResult.Verdict.DOES_NOT_WORK);
        falsePositive.setSelected(verdict == com.ffffff.spidey.model.PayloadResult.Verdict.FALSE_POSITIVE);
        clearVerdict.setEnabled(verdict != null);
        if (result == null || (result.run() == null && verdict == null)) {
            resultChip.set("not run", Look.GRAY);
            resultLine.setText("Run this item to try it, or try it in Repeater and record what happened.");
            positions.setText("");
            positions.setVisible(false);
            return;
        }
        resultChip.set(result.label(), Look.forResult(result));
        StringBuilder line = new StringBuilder();
        if (result.run() != null) {
            long differs = result.positions().stream().filter(p -> p.startsWith("differs")).count();
            long tried = result.positions().stream().filter(p -> p.startsWith("differs") || p.startsWith("same")).count();
            line.append("Last run ").append(TIME.format(result.runAt())).append("  ·  ");
            line.append(switch (result.run()) {
                case DIFFERED -> "differed in " + differs + " of " + tried + (tried == 1 ? " place" : " places")
                        + (verdict == null ? " - review it and record your verdict" : "");
                case NO_EFFECT -> "answered like the original in " + (tried == 1 ? "the one place" : "all " + tried + " places");
                case FAILED -> "nothing came back";
            });
        }
        if (verdict != null) {
            line.append(line.isEmpty() ? "" : "  ·  ").append("you marked it ").append(verdict.label());
        }
        resultLine.setText(line.toString());
        positions.setText(String.join("\n", result.positions()));
        positions.setVisible(!result.positions().isEmpty());
    }

    private static final java.time.format.DateTimeFormatter TIME =
            java.time.format.DateTimeFormatter.ofPattern("HH:mm").withZone(java.time.ZoneId.systemDefault());

    /** Where "Open in Repeater" goes: the request with the payload in place, and a tab label. */
    void onOpenInRepeater(BiConsumer<ProbeRequest, String> action) {
        this.repeater = action == null ? (r, l) -> {
        } : action;
    }

    void show(Payload payload, PayloadGuide.Explanation explanation, com.ffffff.spidey.model.PayloadResult result) {
        this.payload = payload;
        this.current = explanation;
        showResult(result);
        boolean ai = payload.name().startsWith(Payload.MODEL_PREFIX);
        heading.setText(ai ? payload.name().substring(Payload.MODEL_PREFIX.length()) : payload.name());
        if (ai) {
            badge.set("AI", Look.PURPLE);
        } else if (payload.destructive()) {
            badge.set("destructive", Look.ORANGE);
        } else {
            badge.set("", Look.GRAY);
        }

        value.set(explanation.value());
        decoded.set(explanation.decoded());
        String whereText = explanation.where();
        if (!explanation.sentAs().isEmpty()) {
            whereText += "\nSent as: " + explanation.sentAs();
        }
        where.set(whereText);
        showChange(explanation);
        why.set(explanation.why());
        expect.set(explanation.expect());
        StringBuilder numbered = new StringBuilder();
        for (int i = 0; i < explanation.steps().size(); i++) {
            numbered.append(i == 0 ? "" : "\n").append(i + 1).append(".  ").append(explanation.steps().get(i));
        }
        steps.set(numbered.toString());

        openInRepeater.setEnabled(explanation.hasRequest());
        copyDecoded.setVisible(!explanation.decoded().isEmpty());
        setVisible(true);
        revalidate();
        repaint();
    }

    void clear() {
        current = null;
        payload = null;
        setVisible(false);
    }

    /** Before and after, with the span that differs picked out in the after line. */
    private void showChange(PayloadGuide.Explanation e) {
        if (e.before().isEmpty() || e.after().isEmpty()) {
            changeBlock.setVisible(false);
            return;
        }
        changeBlock.setVisible(true);
        String before = e.before();
        String after = e.after();
        int prefix = 0;
        int max = Math.min(before.length(), after.length());
        while (prefix < max && before.charAt(prefix) == after.charAt(prefix)) {
            prefix++;
        }
        int suffix = 0;
        while (suffix < max - prefix
                && before.charAt(before.length() - 1 - suffix) == after.charAt(after.length() - 1 - suffix)) {
            suffix++;
        }

        SimpleAttributeSet label = new SimpleAttributeSet();
        StyleConstants.setForeground(label, Look.muted());
        StyleConstants.setFontFamily(label, change.getFont().getFamily());
        SimpleAttributeSet plain = new SimpleAttributeSet();
        StyleConstants.setForeground(plain, Look.foreground());
        SimpleAttributeSet old = new SimpleAttributeSet(plain);
        StyleConstants.setForeground(old, Look.mix(Look.foreground(), Look.background(), 0.65));
        SimpleAttributeSet changed = new SimpleAttributeSet(plain);
        StyleConstants.setBackground(changed, Look.tint(Look.GREEN));
        StyleConstants.setForeground(changed, Look.ink(Look.GREEN));
        StyleConstants.setBold(changed, true);

        StyledDocument doc = change.getStyledDocument();
        try {
            doc.remove(0, doc.getLength());
            doc.insertString(doc.getLength(), "original   ", label);
            doc.insertString(doc.getLength(), before, old);
            doc.insertString(doc.getLength(), "\n\nwith it    ", label);
            doc.insertString(doc.getLength(), after.substring(0, prefix), plain);
            doc.insertString(doc.getLength(), after.substring(prefix, after.length() - suffix), changed);
            doc.insertString(doc.getLength(), after.substring(after.length() - suffix), plain);
            if (e.otherPlaces() > 0) {
                doc.insertString(doc.getLength(), "\n\n+ " + e.otherPlaces() + " more place"
                        + (e.otherPlaces() == 1 ? "" : "s") + " when the item is run", label);
            }
        } catch (BadLocationException impossible) {
            change.setText("original   " + before + "\n\nwith it    " + after);
        }
    }

    private void copy(String text, String message) {
        if (text == null || text.isEmpty()) {
            return;
        }
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        flash(message);
    }

    private void flash(String message) {
        done.setText(message);
        doneFade.restart();
    }

    // ------------------------------------------------------------------ Scrollable

    @Override
    public Dimension getPreferredScrollableViewportSize() {
        return getPreferredSize();
    }

    @Override
    public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
        return 16;
    }

    @Override
    public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
        return Math.max(16, visible.height - 32);
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        // Wrap to the panel's width rather than scroll sideways.
        return true;
    }

    @Override
    public boolean getScrollableTracksViewportHeight() {
        return false;
    }

    /** A small heading over a wrapping, selectable text. Hidden when it has nothing to say. */
    private static final class Block extends JPanel {

        private final JTextArea text = new JTextArea();

        Block(String title, boolean mono, String name) {
            super(new BorderLayout(0, 3));
            setOpaque(false);
            text.setName(name);
            text.setEditable(false);
            text.setLineWrap(true);
            // Values often have no spaces at all; break them anywhere rather than overflow.
            text.setWrapStyleWord(!mono);
            text.setOpaque(false);
            text.setBorder(BorderFactory.createEmptyBorder(0, 2, 0, 2));
            if (mono) {
                text.setFont(Look.mono(text.getFont()));
            }
            add(label(title), BorderLayout.NORTH);
            add(text, BorderLayout.CENTER);
        }

        void set(String content) {
            boolean blank = content == null || content.isBlank();
            text.setText(blank ? "" : content);
            setVisible(!blank);
        }

        static JLabel label(String title) {
            JLabel label = new Look.Muted(title.toUpperCase(java.util.Locale.ROOT));
            label.setFont(Look.scaled(label.getFont(), 0.82f, Font.BOLD));
            return label;
        }
    }
}
