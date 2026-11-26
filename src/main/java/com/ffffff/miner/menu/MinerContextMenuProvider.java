package com.ffffff.miner.menu;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.ui.contextmenu.ContextMenuEvent;
import burp.api.montoya.ui.contextmenu.ContextMenuItemsProvider;
import com.ffffff.miner.Branding;
import com.ffffff.miner.config.SettingsRegistry;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRegistry;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.SiteMapExpander;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.TaskHandle;
import com.ffffff.miner.task.TaskManager;

import javax.swing.JMenu;
import javax.swing.JMenuItem;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

/**
 * The right-click menu, generated from {@link ScanRegistry}.
 *
 * <p>Merging both tools means ~26 actions, which as one flat list would be unusable. They
 * are grouped into one top-level {@code ffffffminer} menu with a submenu per scan
 * group, so the menu has three entries at the top level regardless of how many scans
 * exist.
 *
 * <p>{@code provideMenuItems} runs on the EDT every time the user right-clicks, so it
 * does no I/O: site-map expansion and classification happen after the click, on a worker
 * thread.
 */
public final class MinerContextMenuProvider implements ContextMenuItemsProvider {

    private static final int MAX_SITEMAP_ENTRIES = 5_000;

    private final MontoyaApi api;
    private final ScanRegistry registry;
    private final TaskManager tasks;
    private final SettingsRegistry settings;
    private final MinerLog.Tagged log;
    private final SiteMapExpander expander;

    public MinerContextMenuProvider(MontoyaApi api, ScanRegistry registry, TaskManager tasks,
                                    SettingsRegistry settings, MinerLog.Tagged log) {
        this.api = api;
        this.registry = registry;
        this.tasks = tasks;
        this.settings = settings;
        this.log = log;
        this.expander = new SiteMapExpander(api, MAX_SITEMAP_ENTRIES);
    }

    @Override
    public List<Component> provideMenuItems(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = selectionFrom(event);
        if (selected.isEmpty() || registry.size() == 0) {
            return List.of();
        }

        boolean anyResponse = selected.stream().anyMatch(rr -> {
            try {
                return rr.response() != null;
            } catch (RuntimeException e) {
                return false;
            }
        });
        boolean hasSelection = event.messageEditorRequestResponse()
                .map(m -> m.selectionOffsets().isPresent())
                .orElse(false);

        JMenu root = new JMenu(Branding.NAME);
        boolean added = false;

        for (FindingType.Group group : FindingType.Group.values()) {
            List<ScanDescriptor> scans = registry.inGroup(group);
            if (scans.isEmpty()) {
                continue;
            }
            JMenu submenu = new JMenu(group.displayName());
            for (ScanDescriptor scan : scans) {
                submenu.add(itemFor(scan, selected, anyResponse, hasSelection));
            }
            root.add(submenu);
            added = true;
        }

        return added ? List.of(root) : List.of();
    }

    private JMenuItem itemFor(ScanDescriptor scan, List<HttpRequestResponse> selected,
                              boolean anyResponse, boolean hasSelection) {
        JMenuItem item = new JMenuItem(scan.label());
        if (!scan.description().isBlank()) {
            item.setToolTipText(scan.description());
        }

        boolean enabled = switch (scan.requirement()) {
            case REQUEST -> true;
            case RESPONSE -> anyResponse;
            case SELECTION -> hasSelection;
        };
        item.setEnabled(enabled);
        if (!enabled) {
            item.setToolTipText(switch (scan.requirement()) {
                case RESPONSE -> "Needs a response; the selected items have requests only.";
                case SELECTION -> "Highlight something in the message editor first.";
                case REQUEST -> "";
            });
        }

        item.addActionListener(e -> launch(scan, selected));
        return item;
    }

    /**
     * Queues a scan. Everything expensive - site-map expansion, classification - happens
     * on the worker, because this is still the EDT.
     */
    private void launch(ScanDescriptor scan, List<HttpRequestResponse> selected) {
        List<ScanTarget> seeds = new ArrayList<>(selected.size());
        for (HttpRequestResponse rr : selected) {
            seeds.add(ScanTarget.of(rr));
        }

        // Snapshot the settings at launch, so later edits cannot alter this run.
        var snapshot = settings.snapshot();
        String target = describe(seeds);

        TaskHandle handle = tasks.submit(scan.label(), target, task -> {
            List<ScanTarget> targets = seeds;
            if (scan.expandsSiteMap()) {
                task.setMessage("expanding site map…");
                SiteMapExpander.Expansion expansion = expander.expand(seeds, kindsFor(scan));
                if (!expansion.targets().isEmpty()) {
                    targets = expansion.targets();
                }
                if (expansion.truncated()) {
                    // Never silently under-report: a capped expansion looks like a clean
                    // result otherwise.
                    log.warn(scan.label() + ": site-map expansion hit the "
                            + MAX_SITEMAP_ENTRIES + "-entry cap; some files were not scanned");
                    task.setMessage("site-map expansion capped at " + MAX_SITEMAP_ENTRIES);
                }
            }

            task.setTotal(targets.size());
            log.info(scan.label() + ": starting on " + targets.size() + " target(s)");
            scan.launcher().launch(new ScanRequest(scan.id(), targets, snapshot, task));
        });

        log.debug("queued " + scan.label() + " as task #" + handle.id());
    }

    /** Which content kinds a scan's site-map expansion should keep. */
    private static ContentClassifier.Kind[] kindsFor(ScanDescriptor scan) {
        if (scan.group() == FindingType.Group.JS_ANALYSIS) {
            return new ContentClassifier.Kind[]{
                    ContentClassifier.Kind.JAVASCRIPT,
                    ContentClassifier.Kind.JSON,
                    ContentClassifier.Kind.CSS,
                    ContentClassifier.Kind.SOURCE_MAP,
                    ContentClassifier.Kind.HTML};
        }
        return new ContentClassifier.Kind[0];
    }

    private static String describe(List<ScanTarget> seeds) {
        if (seeds.isEmpty()) {
            return "";
        }
        ScanTarget first = seeds.get(0);
        return (seeds.size() == 1)
                ? first.authority() + first.path()
                : first.authority() + " (+" + (seeds.size() - 1) + " more)";
    }

    private static List<HttpRequestResponse> selectionFrom(ContextMenuEvent event) {
        List<HttpRequestResponse> selected = event.selectedRequestResponses();
        if (!selected.isEmpty()) {
            return selected;
        }
        // Right-clicking inside a message editor selects nothing in the list sense, but
        // the editor's own message is clearly what the user means.
        return event.messageEditorRequestResponse()
                .map(m -> List.of(m.requestResponse()))
                .orElse(List.of());
    }
}
