package com.ffffff.miner.scan;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.ScanDescriptor;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.core.Urls;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.store.LiveEvidenceRef;

import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Reports what a host actually serves, grouped by content kind.
 *
 * <p>Useful in its own right - it answers "what will the JavaScript analysers even look
 * at here?" before you commit to a long scan - and it exercises the whole pipeline
 * (registry, menu, task, site-map expansion, classification, findings, persistence)
 * without needing any detection logic.
 *
 * <p>It is also the check that would have caught js-miner's extension-only filtering:
 * anything classified as JavaScript from a Content-Type or a content sniff, rather than
 * from a {@code .js} suffix, is called out explicitly.
 */
public final class ContentInventoryScan {

    public static final String ID = "core.content-inventory";

    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public ContentInventoryScan(FindingSink sink, MinerLog.Tagged log) {
        this.sink = sink;
        this.log = log;
    }

    public ScanDescriptor descriptor() {
        return ScanDescriptor.builder(ID, "Content inventory")
                .group(FindingType.Group.UTILITY)
                .order(10)
                .requires(ScanDescriptor.Requirement.RESPONSE)
                .expandsSiteMap(true)
                .description("Classifies everything this host serves and reports the counts. "
                        + "Sends no requests.")
                .launcher(this::run)
                .build();
    }

    private void run(ScanRequest request) {
        Map<String, HostInventory> byHost = new LinkedHashMap<>();

        for (ScanTarget target : request.targets()) {
            request.handle().cancellation().check();
            request.handle().advance();

            if (!target.hasResponse()) {
                continue;
            }
            ContentClassifier.Kind kind = ContentClassifier.classify(target.message());
            HostInventory inventory =
                    byHost.computeIfAbsent(target.authority(), h -> new HostInventory(target));
            inventory.record(kind, target);
        }

        for (HostInventory inventory : byHost.values()) {
            request.handle().cancellation().check();
            inventory.report(sink, request);
            request.handle().countFinding();
        }
        log.info("content inventory covered " + request.size() + " response(s) across "
                + byHost.size() + " host(s)");
    }

    /** Per-host counts plus the interesting outliers. */
    private static final class HostInventory {
        private final ScanTarget representative;
        private final Map<ContentClassifier.Kind, Integer> counts =
                new EnumMap<>(ContentClassifier.Kind.class);
        private final List<String> undetectableByExtension = new java.util.ArrayList<>();

        HostInventory(ScanTarget representative) {
            this.representative = representative;
        }

        void record(ContentClassifier.Kind kind, ScanTarget target) {
            counts.merge(kind, 1, Integer::sum);

            // The whole point of the classifier: these are the files upstream js-miner
            // would have skipped, because their path carries no useful extension.
            if (kind == ContentClassifier.Kind.JAVASCRIPT || kind == ContentClassifier.Kind.JSON) {
                String extension = Urls.extension(target.url());
                boolean extensionSaysSo = switch (kind) {
                    case JAVASCRIPT -> extension.equals("js") || extension.equals("mjs")
                            || extension.equals("cjs");
                    case JSON -> extension.equals("json");
                    default -> true;
                };
                if (!extensionSaysSo && undetectableByExtension.size() < 100) {
                    undetectableByExtension.add(target.path() + "  (" + kind + ")");
                }
            }
        }

        void report(FindingSink sink, ScanRequest request) {
            StringBuilder detail = new StringBuilder("Content served by ")
                    .append(representative.authority()).append(":\n");
            counts.forEach((kind, count) -> detail.append("  ").append(kind)
                    .append(": ").append(count).append('\n'));

            if (!undetectableByExtension.isEmpty()) {
                detail.append("\n").append(undetectableByExtension.size())
                        .append(" file(s) identified by content type or content rather than by "
                                + "file extension. A scanner that matches on the URL suffix alone "
                                + "would miss these.\n");
            }

            EvidenceRef ref = new LiveEvidenceRef(representative.message());
            FindingDraft.Builder draft = FindingDraft.of(FindingType.CONTENT_INVENTORY, ref)
                    .discriminator(representative.authority())
                    .detail(detail.toString())
                    .attribute("responses", Integer.toString(
                            counts.values().stream().mapToInt(Integer::intValue).sum()));

            counts.forEach((kind, count) ->
                    draft.evidence(Evidence.of(kind + " × " + count)));
            for (String path : undetectableByExtension) {
                draft.evidence(Evidence.of(path, "not identifiable by extension"));
            }
            sink.accept(draft.build());
        }
    }
}
