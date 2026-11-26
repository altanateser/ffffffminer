package com.ffffff.spidey.ui;

import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.UIManager;
import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Path2D;

/**
 * spidEy's colours and the few painted pieces the panels share.
 *
 * <p>Every colour is derived from Burp's current theme at paint time rather than fixed, so the
 * same accent reads on the dark theme and the light one, and a theme switch needs no restart.
 * Accents are mid-saturation on purpose: they have to carry meaning on both backgrounds.
 */
final class Look {

    static final Color BLUE = new Color(0x4C8DF6);
    static final Color GREEN = new Color(0x3DAA6D);
    static final Color AMBER = new Color(0xE0A436);
    static final Color ORANGE = new Color(0xE57A3A);
    static final Color RED = new Color(0xE25555);
    static final Color PURPLE = new Color(0xA078E6);
    static final Color GRAY = new Color(0x8C939D);

    private Look() {
    }

    static Color background() {
        Color c = UIManager.getColor("Panel.background");
        return c == null ? Color.WHITE : c;
    }

    static Color foreground() {
        Color c = UIManager.getColor("Label.foreground");
        return c == null ? Color.BLACK : c;
    }

    static boolean dark() {
        Color bg = background();
        return (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) < 128;
    }

    /** {@code a} laid over {@code b} at {@code amount} (0 = b, 1 = a). */
    static Color mix(Color a, Color b, double amount) {
        double t = Math.max(0, Math.min(1, amount));
        return new Color(
                (int) Math.round(a.getRed() * t + b.getRed() * (1 - t)),
                (int) Math.round(a.getGreen() * t + b.getGreen() * (1 - t)),
                (int) Math.round(a.getBlue() * t + b.getBlue() * (1 - t)));
    }

    /** Secondary text: present, but quieter than the thing it describes. */
    static Color muted() {
        return mix(foreground(), background(), 0.6);
    }

    /** The fill behind an accent - stronger on dark, where a faint tint disappears. */
    static Color tint(Color accent) {
        return mix(accent, background(), dark() ? 0.22 : 0.14);
    }

    /** Accent text that stays readable on its own tint. */
    static Color ink(Color accent) {
        return dark() ? mix(accent, Color.WHITE, 0.75) : mix(accent, Color.BLACK, 0.7);
    }

    static Font mono(Font base) {
        return new Font(Font.MONOSPACED, Font.PLAIN, base.getSize());
    }

    static Font scaled(Font base, float factor, int style) {
        return base.deriveFont(style, base.getSize2D() * factor);
    }

    static Graphics2D smooth(Graphics g) {
        Graphics2D g2 = (Graphics2D) g.create();
        g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
        g2.setRenderingHint(RenderingHints.KEY_STROKE_CONTROL, RenderingHints.VALUE_STROKE_PURE);
        return g2;
    }

    /** Colour for a ranking score: the scale the table sorts by, at a glance. */
    static Color forScore(double score) {
        if (score >= 4) {
            return RED;
        }
        if (score >= 3) {
            return ORANGE;
        }
        if (score >= 2) {
            return AMBER;
        }
        return GRAY;
    }

    /** Colour for a payload's result: the tester's call if made, else what the run saw. */
    static Color forResult(com.ffffff.spidey.model.PayloadResult result) {
        if (result == null) {
            return GRAY;
        }
        if (result.verdict() != null) {
            return switch (result.verdict()) {
                case WORKS -> GREEN;
                case DOES_NOT_WORK -> GRAY;
                case FALSE_POSITIVE -> PURPLE;
            };
        }
        if (result.run() == null) {
            return GRAY;
        }
        return switch (result.run()) {
            case DIFFERED -> AMBER;
            case NO_EFFECT -> GRAY;
            case FAILED -> RED;
        };
    }

    static Color forMethod(String method) {
        return switch (method == null ? "" : method) {
            case "GET", "HEAD" -> BLUE;
            case "POST" -> GREEN;
            case "PUT", "PATCH" -> AMBER;
            case "DELETE" -> RED;
            default -> GRAY;
        };
    }

    /** Secondary text that follows the theme, including a theme switch while Burp runs. */
    static class Muted extends JLabel {

        Muted(String text) {
            super(text);
        }

        @Override
        protected void paintComponent(Graphics g) {
            setForeground(muted());
            super.paintComponent(g);
        }
    }

    /**
     * A pill with tinted fill and accent text.
     *
     * <p>Painted rather than bordered so it looks the same under any look-and-feel Burp
     * installs; text stays plain because Burp disables HTML in Swing labels.
     */
    static final class Chip extends JLabel {

        private Color accent = GRAY;

        Chip() {
            setOpaque(false);
            setFont(scaled(getFont(), 0.92f, Font.BOLD));
            setBorder(javax.swing.BorderFactory.createEmptyBorder(2, 8, 2, 8));
        }

        void set(String text, Color accent) {
            this.accent = accent;
            setText(text);
            setVisible(text != null && !text.isEmpty());
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = smooth(g);
            int arc = getHeight();
            g2.setColor(tint(accent));
            g2.fillRoundRect(0, 0, getWidth() - 1, getHeight() - 1, arc, arc);
            g2.setColor(mix(accent, background(), 0.55));
            g2.drawRoundRect(0, 0, getWidth() - 1, getHeight() - 1, arc, arc);
            g2.dispose();
            setForeground(ink(accent));
            super.paintComponent(g);
        }
    }

    /**
     * A round status mark: a turning arc while something is running, otherwise a glyph.
     *
     * <p>Glyphs are drawn, not typed, so they do not depend on which symbols Burp's font has.
     */
    static final class StatusMark extends JComponent {

        enum Glyph { SPIN, CHECK, INFO, WARN, CROSS, DASH }

        private Glyph glyph = Glyph.INFO;
        private Color accent = BLUE;
        private int angle;

        StatusMark(int size) {
            Dimension d = new Dimension(size, size);
            setPreferredSize(d);
            setMinimumSize(d);
            setMaximumSize(d);
        }

        void set(Glyph glyph, Color accent) {
            this.glyph = glyph;
            this.accent = accent;
            repaint();
        }

        /** Advances the spinner one step; called by the owner's animation timer. */
        void step() {
            angle = (angle + 330) % 360;
            if (glyph == Glyph.SPIN) {
                repaint();
            }
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = smooth(g);
            int size = Math.min(getWidth(), getHeight()) - 2;
            int x = (getWidth() - size) / 2;
            int y = (getHeight() - size) / 2;
            float stroke = Math.max(2f, size / 8f);
            g2.setStroke(new BasicStroke(stroke, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            if (glyph == Glyph.SPIN) {
                int inset = Math.round(stroke / 2);
                g2.setColor(mix(accent, background(), 0.3));
                g2.drawOval(x + inset, y + inset, size - 2 * inset, size - 2 * inset);
                g2.setColor(accent);
                g2.drawArc(x + inset, y + inset, size - 2 * inset, size - 2 * inset, angle, 100);
                g2.dispose();
                return;
            }
            g2.setColor(accent);
            g2.fillOval(x, y, size, size);
            g2.setColor(dark() ? mix(Color.BLACK, accent, 0.75) : Color.WHITE);
            double cx = x + size / 2.0;
            double cy = y + size / 2.0;
            double r = size * 0.24;
            Path2D path = new Path2D.Double();
            switch (glyph) {
                case CHECK -> {
                    path.moveTo(cx - r, cy + r * 0.05);
                    path.lineTo(cx - r * 0.3, cy + r * 0.75);
                    path.lineTo(cx + r, cy - r * 0.65);
                }
                case CROSS -> {
                    path.moveTo(cx - r * 0.8, cy - r * 0.8);
                    path.lineTo(cx + r * 0.8, cy + r * 0.8);
                    path.moveTo(cx + r * 0.8, cy - r * 0.8);
                    path.lineTo(cx - r * 0.8, cy + r * 0.8);
                }
                case WARN -> {
                    path.moveTo(cx, cy - r);
                    path.lineTo(cx, cy + r * 0.25);
                    path.moveTo(cx, cy + r * 0.95);
                    path.lineTo(cx, cy + r * 0.96);
                }
                case INFO -> {
                    path.moveTo(cx, cy - r * 0.95);
                    path.lineTo(cx, cy - r * 0.94);
                    path.moveTo(cx, cy - r * 0.2);
                    path.lineTo(cx, cy + r);
                }
                default -> {
                    path.moveTo(cx - r * 0.8, cy);
                    path.lineTo(cx + r * 0.8, cy);
                }
            }
            g2.draw(path);
            g2.dispose();
        }
    }
}
