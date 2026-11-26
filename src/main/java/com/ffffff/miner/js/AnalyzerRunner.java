package com.ffffff.miner.js;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingSink;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.ScanBody;
import com.ffffff.miner.core.ScanRequest;
import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.task.Cancellation;

import java.util.ArrayList;
import java.util.List;

/**
 * Drives a set of analysers over a set of responses.
 *
 * <p>Shared by menu-launched scans and the always-on passive engine, so both behave
 * identically - upstream js-miner had subtly different paths for the two and it showed.
 *
 * <p>Per response, the body is extracted and decoded <em>once</em> and the content
 * classified <em>once</em>, then every applicable analyser reuses both. With a dozen
 * analysers over multi-megabyte bundles this is the difference between one pass and a
 * dozen.
 */
public final class AnalyzerRunner {

    private final List<Analyzer> analyzers;
    private final JsSettings settings;
    private final FindingSink sink;
    private final MinerLog.Tagged log;

    public AnalyzerRunner(List<Analyzer> analyzers, JsSettings settings,
                          FindingSink sink, MinerLog.Tagged log) {
        this.analyzers = List.copyOf(analyzers);
        this.settings = settings;
        this.sink = sink;
        this.log = log;
    }

    public List<Analyzer> analyzers() {
        return analyzers;
    }

    /** Runs every analyser whose {@code accepts()} matches, across all targets. */
    public void run(ScanRequest request) {
        run(request, analyzers);
    }

    /** Runs a subset, for a menu action that launched one specific analyser. */
    public void run(ScanRequest request, List<Analyzer> selected) {
        int maxBody = request.settings().integer(settings.maxBodyBytes);
        Cancellation cancellation = request.handle().cancellation();
        int analysed = 0;
        int skipped = 0;

        for (ScanTarget target : request.targets()) {
            cancellation.check();
            request.handle().advance();

            if (!target.hasResponse()) {
                skipped++;
                continue;
            }

            // Once per response, shared by every analyser below.
            ContentClassifier.Kind kind = ContentClassifier.classify(target.message());
            ScanBody body = ScanBody.fromResponse(target.message(), maxBody);
            if (body.isEmpty()) {
                skipped++;
                continue;
            }

            AnalysisContext context = new AnalysisContext(
                    target, body, kind, sink, request.settings(), cancellation, log);

            boolean ran = false;
            for (Analyzer analyzer : selected) {
                cancellation.check();
                if (!accepts(analyzer, kind)) {
                    continue;
                }
                ran = true;
                try {
                    analyzer.analyze(context);
                } catch (Cancellation.CancelledException e) {
                    throw e;
                } catch (Exception e) {
                    // One analyser failing must not abandon the rest of the response, or
                    // the rest of the scan. Surfaced as a finding so it is not invisible.
                    log.warn(analyzer.id() + " failed on " + target.url(), e);
                    reportError(context, analyzer, e);
                }
            }
            if (ran) {
                analysed++;
            } else {
                skipped++;
            }
        }

        request.handle().setMessage(analysed + " analysed, " + skipped + " skipped");
        log.info("analysed " + analysed + " response(s), skipped " + skipped
                + " (no response, empty, or no applicable analyser)");
    }

    private static boolean accepts(Analyzer analyzer, ContentClassifier.Kind kind) {
        for (ContentClassifier.Kind accepted : analyzer.accepts()) {
            if (accepted == kind) {
                return true;
            }
        }
        return false;
    }

    private static void reportError(AnalysisContext context, Analyzer analyzer, Exception e) {
        List<Evidence> evidence = new ArrayList<>();
        evidence.add(Evidence.of(e.getClass().getSimpleName()
                + (e.getMessage() == null ? "" : ": " + e.getMessage())));
        context.report(context.draft(FindingType.SCAN_ERROR)
                .title(analyzer.displayName() + " failed")
                .discriminator(analyzer.id())
                .detail("The " + analyzer.displayName() + " analyser threw while examining "
                        + context.url() + ". Other analysers continued. This is reported "
                        + "rather than swallowed because a silently skipped check looks "
                        + "exactly like a clean result.")
                .evidence(evidence)
                .build());
    }
}
