package com.ffffff.miner.ui;

import com.ffffff.miner.Branding;
import com.ffffff.miner.core.Capabilities;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Font;

/** The single suite tab: Findings, Tasks, Log, Settings, plus a status bar. */
public final class MinerTab {

    private final JPanel root = new JPanel(new BorderLayout());
    private final JTabbedPane tabs = new JTabbedPane();

    public MinerTab(Capabilities capabilities,
                    JComponent findings,
                    JComponent tasks,
                    JComponent log,
                    JComponent settings) {
        tabs.addTab("Findings", findings);
        tabs.addTab("Tasks", tasks);
        tabs.addTab("Log", log);
        tabs.addTab("Settings", settings);

        root.add(tabs, BorderLayout.CENTER);
        root.add(statusBar(capabilities), BorderLayout.SOUTH);
    }

    /** The component handed to {@code registerSuiteTab}. */
    public Component component() {
        return root;
    }

    public static JPanel placeholder(String text) {
        JPanel p = new JPanel();
        p.setLayout(new BoxLayout(p, BoxLayout.Y_AXIS));
        p.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        JLabel label = new JLabel(text);
        label.setAlignmentX(Component.LEFT_ALIGNMENT);
        p.add(label);
        p.add(Box.createVerticalGlue());
        return p;
    }

    private static JPanel statusBar(Capabilities capabilities) {
        JPanel bar = new JPanel();
        bar.setLayout(new BoxLayout(bar, BoxLayout.X_AXIS));
        bar.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));

        JLabel left = new JLabel(Branding.NAME + " " + Branding.version());

        // Keep this short: on a narrow window a long EAST component in a BorderLayout
        // gets clipped at the frame edge rather than eliding. Detail goes in the tooltip.
        String edition = capabilities.isProfessional() ? "Professional" : "Community";
        JLabel right = new JLabel(edition + "  •  " + capabilities.summary());
        right.setToolTipText(capabilities.versionText()
                + " (build " + capabilities.buildNumber() + ")  •  " + capabilities.summary());

        Font small = left.getFont().deriveFont(left.getFont().getSize2D() - 1f);
        left.setFont(small);
        right.setFont(small);
        right.setEnabled(false);

        bar.add(left);
        bar.add(Box.createHorizontalGlue());
        bar.add(right);
        bar.add(Box.createHorizontalStrut(4));
        return bar;
    }
}
