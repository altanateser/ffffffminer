package com.ffffff.spidey.ui;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.Timer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.event.ActionListener;

/**
 * A coloured strip that says what just happened, or what is happening now.
 *
 * <p>Built because a status that lived in a tooltip, and then in a grey line of text, was
 * missed: "the model had nothing to add" looked like no answer at all, and a thinking model
 * looked like a frozen button. While busy the mark turns and the elapsed time counts up, so a
 * minute of GPU time reads as progress rather than as a hang.
 */
final class NoticeBanner extends JPanel {

    enum Kind {
        BUSY(Look.BLUE, Look.StatusMark.Glyph.SPIN),
        SUCCESS(Look.GREEN, Look.StatusMark.Glyph.CHECK),
        NOTICE(Look.AMBER, Look.StatusMark.Glyph.INFO),
        PROBLEM(Look.RED, Look.StatusMark.Glyph.WARN),
        NEUTRAL(Look.GRAY, Look.StatusMark.Glyph.DASH);

        final Color accent;
        final Look.StatusMark.Glyph glyph;

        Kind(Color accent, Look.StatusMark.Glyph glyph) {
            this.accent = accent;
            this.glyph = glyph;
        }
    }

    private final Look.StatusMark mark = new Look.StatusMark(18);
    private final JLabel message = new JLabel(" ");
    private final JLabel detail = new JLabel(" ");
    private final JButton action = linkButton();
    private final JButton dismiss = linkButton();
    private final Timer animation = new Timer(70, e -> tick());

    private Kind kind = Kind.NEUTRAL;
    private long startedNanos;
    private String hint = "";
    private ActionListener actionListener;
    private ActionListener dismissListener;

    NoticeBanner(String name) {
        super(new BorderLayout(10, 0));
        setOpaque(false);
        setBorder(BorderFactory.createEmptyBorder(8, 12, 8, 8));
        message.setName(name);
        message.setFont(Look.scaled(message.getFont(), 1.0f, Font.BOLD));

        JPanel text = new JPanel();
        text.setOpaque(false);
        text.setLayout(new BoxLayout(text, BoxLayout.Y_AXIS));
        text.add(message);
        text.add(detail);

        JPanel buttons = new JPanel();
        buttons.setOpaque(false);
        buttons.setLayout(new BoxLayout(buttons, BoxLayout.X_AXIS));
        buttons.add(action);
        buttons.add(Box.createHorizontalStrut(4));
        buttons.add(dismiss);
        dismiss.setText("Dismiss");
        action.setName("spidey.banner.action");
        dismiss.setName("spidey.banner.dismiss");

        JPanel markHolder = new JPanel(new BorderLayout());
        markHolder.setOpaque(false);
        markHolder.add(mark, BorderLayout.NORTH);

        add(markHolder, BorderLayout.WEST);
        add(text, BorderLayout.CENTER);
        add(buttons, BorderLayout.EAST);

        action.addActionListener(e -> {
            if (actionListener != null) {
                actionListener.actionPerformed(e);
            }
        });
        dismiss.addActionListener(e -> {
            if (dismissListener != null) {
                dismissListener.actionPerformed(e);
            }
        });
        clear();
    }

    /** Something is running: spinner, live elapsed time, and usually a way to stop it. */
    void busy(String text, String hint, long startedNanos, String actionLabel, ActionListener onAction) {
        this.kind = Kind.BUSY;
        this.hint = hint == null ? "" : hint;
        this.startedNanos = startedNanos;
        apply(text, actionLabel, onAction, null);
        updateElapsed();
        if (!animation.isRunning()) {
            animation.start();
        }
    }

    /** A finished outcome. {@code onDismiss} null hides the dismiss link. */
    void show(Kind kind, String text, String detailText, String actionLabel, ActionListener onAction,
              ActionListener onDismiss) {
        animation.stop();
        this.kind = kind;
        this.hint = "";
        apply(text, actionLabel, onAction, onDismiss);
        setDetail(detailText);
    }

    void clear() {
        animation.stop();
        kind = Kind.NEUTRAL;
        message.setText(" ");
        setVisible(false);
    }

    Kind kind() {
        return isVisible() ? kind : null;
    }

    String text() {
        return isVisible() ? message.getText() : "";
    }

    private void apply(String text, String actionLabel, ActionListener onAction, ActionListener onDismiss) {
        message.setText(text);
        message.setToolTipText(text);
        mark.set(kind.glyph, kind.accent);
        actionListener = onAction;
        action.setText(actionLabel == null ? "" : actionLabel);
        action.setVisible(actionLabel != null && onAction != null);
        dismissListener = onDismiss;
        dismiss.setVisible(onDismiss != null);
        setVisible(true);
        revalidate();
        repaint();
    }

    private void setDetail(String text) {
        boolean blank = text == null || text.isBlank();
        detail.setText(blank ? " " : text);
        detail.setVisible(!blank);
    }

    private void tick() {
        mark.step();
        updateElapsed();
    }

    private void updateElapsed() {
        long seconds = Math.max(0, (System.nanoTime() - startedNanos) / 1_000_000_000L);
        String elapsed = seconds < 60
                ? seconds + " s"
                : (seconds / 60) + " min " + String.format("%02d", seconds % 60) + " s";
        setDetail(hint.isEmpty() ? elapsed : elapsed + "  ·  " + hint);
    }

    @Override
    protected void paintComponent(Graphics g) {
        Graphics2D g2 = Look.smooth(g);
        int w = getWidth() - 1;
        int h = getHeight() - 1;
        g2.setColor(Look.tint(kind.accent));
        g2.fillRoundRect(0, 0, w, h, 12, 12);
        g2.setColor(Look.mix(kind.accent, Look.background(), 0.6));
        g2.drawRoundRect(0, 0, w, h, 12, 12);
        g2.setColor(kind.accent);
        g2.fillRoundRect(0, 0, 4, h + 1, 4, 4);
        g2.dispose();
        message.setForeground(Look.ink(kind.accent));
        detail.setForeground(Look.mix(Look.ink(kind.accent), Look.background(), 0.7));
        Color link = Look.ink(kind.accent);
        action.setForeground(link);
        dismiss.setForeground(Look.mix(link, Look.background(), 0.7));
        super.paintComponent(g);
    }

    private static JButton linkButton() {
        JButton button = new JButton();
        button.setBorderPainted(false);
        button.setContentAreaFilled(false);
        button.setFocusPainted(false);
        button.setOpaque(false);
        button.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
        button.setFont(Look.scaled(button.getFont(), 1.0f, Font.BOLD));
        return button;
    }
}
