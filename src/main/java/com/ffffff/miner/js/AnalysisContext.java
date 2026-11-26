package com.ffffff.miner.js;

import com.ffffff.miner.config.SettingsSnapshot;
import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.EvidenceRef;
import com.ffffff.miner.core.FindingDraft;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.store.LiveEvidenceRef;
import com.ffffff.miner.task.Cancellation;

import java.util.List;

/**
 * Everything an analyser needs for one response, created once and shared by all of them.
 *
 * <p>The {@link ScanBody} in particular is shared deliberately: it decodes the body
 * exactly once, so adding an analyser costs a scan of an existing string rather than
 * another full decode and copy.
 */
public final class AnalysisContext {

    private final ScanTarget target;
    private final String url;
    private final ScanBody body;
    private final ContentClassifier.Kind kind;
    private final FindingSink sink;
    private final SettingsSnapshot settings;
    private final Cancellation cancellation;
    private final MinerLog.Tagged log;
    private EvidenceRef ref;

    public AnalysisContext(ScanTarget target, ScanBody body, ContentClassifier.Kind kind,
                           FindingSink sink, SettingsSnapshot settings,
                           Cancellation cancellation, MinerLog.Tagged log) {
        this(target, target.url(), null, body, kind, sink, settings, cancellation, log);
    }

    /**
     * Builds a context around an explicit {@link EvidenceRef} rather than a live Burp
     * message, so analysers can be exercised without a running Burp.
     */
    public static AnalysisContext of(String url, EvidenceRef ref, ScanBody body,
                                     ContentClassifier.Kind kind, FindingSink sink,
                                     SettingsSnapshot settings, MinerLog.Tagged log) {
        return new AnalysisContext(null, url, ref, body, kind, sink, settings,
                Cancellation.none(), log);
    }

    private AnalysisContext(ScanTarget target, String url, EvidenceRef ref, ScanBody body,
                            ContentClassifier.Kind kind, FindingSink sink,
                            SettingsSnapshot settings, Cancellation cancellation,
                            MinerLog.Tagged log) {
        this.target = target;
        this.url = url;
        this.ref = ref;
        this.body = body;
        this.kind = kind;
        this.sink = sink;
        this.settings = settings;
        this.cancellation = cancellation;
        this.log = log;
    }

    public ScanTarget target() {
        return target;
    }

    public ScanBody body() {
        return body;
    }

    public ContentClassifier.Kind kind() {
        return kind;
    }

    public SettingsSnapshot settings() {
        return settings;
    }

    public Cancellation cancellation() {
        return cancellation;
    }

    public MinerLog.Tagged log() {
        return log;
    }

    public String url() {
        return url;
    }

    /** Lazily built, since a response with no findings never needs one. */
    public EvidenceRef ref() {
        if (ref == null) {
            ref = new LiveEvidenceRef(target.message());
        }
        return ref;
    }

    /** The live target, absent when the context was built for a test. */
    public java.util.Optional<ScanTarget> targetIfLive() {
        return java.util.Optional.ofNullable(target);
    }

    /** Reports a finding consolidating several matches into one row. */
    public void report(FindingType type, String discriminator, String detail, List<Evidence> evidence) {
        if (evidence.isEmpty()) {
            return;
        }
        sink.accept(FindingDraft.of(type, ref())
                .discriminator(discriminator)
                .detail(detail)
                .evidence(evidence)
                .build());
    }

    /** Reports a finding built directly, when severity or attributes need overriding. */
    public void report(FindingDraft draft) {
        sink.accept(draft);
    }

    public FindingDraft.Builder draft(FindingType type) {
        return FindingDraft.of(type, ref());
    }
}
