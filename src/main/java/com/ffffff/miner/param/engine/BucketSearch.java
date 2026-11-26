package com.ffffff.miner.param.engine;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.ffffff.miner.logging.MinerLog;
import com.ffffff.miner.param.fingerprint.ResponseGroup;
import com.ffffff.miner.task.Cancellation;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.IntConsumer;

/**
 * Finds which of a very large candidate list an application actually accepts, using
 * bucketed binary search.
 *
 * <p>The insight it is built on: you do not have to test names one at a time. Send a
 * hundred at once, and if the response is indistinguishable from the baseline, all
 * hundred are eliminated by a single request. Only a batch that <em>does</em> change the
 * response gets split. Finding a handful of live parameters among 65 000 candidates costs
 * on the order of {@code baseline + k·log₂(n)} requests instead of 65 000.
 *
 * <p>Correctness rests entirely on the response comparison, so most of the machinery here
 * exists to avoid believing a difference that was not caused by the names: the
 * confirmation re-send, the decoy check, folding unexplained noise into the baseline, and
 * the stability floor. Without them, a page carrying a rotating CSRF token reports the
 * entire wordlist as discovered.
 */
public final class BucketSearch {

    /** Callbacks for a run, so the engine does not depend on the reporting layer. */
    public interface Observer {
        void onDiscovered(String name, HttpRequestResponse evidence, List<String> differences);

        default void onEliminated(int count) {
        }

        /** The run gave up. Surfaced to the user rather than silently returning nothing. */
        default void onAborted(String reason) {
        }
    }

    /** Tuning for one run. */
    public record Config(String canary,
                         int baselineSamples,
                         int seedBucketSize,
                         int maxBucketSize,
                         int forcedBucketSize,
                         int minGroupStrength,
                         int maxFindings) {

        public static Config defaults(String canary, int seedBucketSize, int maxBucketSize) {
            return new Config(canary, 4, seedBucketSize, maxBucketSize, 0, 6, 100);
        }
    }

    /** What a run cost, for the finding detail and the logarithmic-cost assertion. */
    public record Stats(int candidates, int probes, int discovered, int baselineStrength) {
        @Override
        public String toString() {
            return probes + " request(s) for " + candidates + " candidate(s), "
                    + discovered + " found, baseline stability " + baselineStrength;
        }
    }

    /** Result of a run. */
    public record Result(List<String> discovered, Stats stats, String abortReason) {
        public boolean aborted() {
            return abortReason != null;
        }
    }

    private final MinerLog.Tagged log;

    public BucketSearch(MinerLog.Tagged log) {
        this.log = log;
    }

    public Result run(ProbeSender sender, Config config, List<String> candidates,
                      Cancellation cancellation, Observer observer, IntConsumer progress) {
        List<String> discovered = new ArrayList<>();
        Counter probes = new Counter();

        if (candidates.isEmpty()) {
            return new Result(discovered, new Stats(0, 0, 0, 0), null);
        }

        ResponseGroup baseline = new ResponseGroup();
        if (!establishBaseline(sender, config, baseline, cancellation, probes)) {
            String reason = "could not reach the target to establish a baseline";
            observer.onAborted(reason);
            return new Result(discovered, new Stats(candidates.size(), probes.value, 0, 0), reason);
        }
        log.debug("baseline: " + baseline);

        if (baseline.strength() < config.minGroupStrength()) {
            // Every measurable feature moved between identical requests, so nothing we
            // could measure afterwards would mean anything.
            String reason = "responses are too unstable to mine reliably (only "
                    + baseline.strength() + " stable features)";
            observer.onAborted(reason);
            return new Result(discovered,
                    new Stats(candidates.size(), probes.value, 0, baseline.strength()), reason);
        }

        BucketSizer sizer = (config.forcedBucketSize() > 0)
                ? BucketSizer.fixed(config.forcedBucketSize())
                : new BucketSizer(config.seedBucketSize(), config.maxBucketSize());

        Deque<List<String>> work = new ArrayDeque<>();
        int cursor = 0;
        int settled = 0;

        while ((cursor < candidates.size() || !work.isEmpty())
                && discovered.size() < config.maxFindings()) {
            cancellation.check();

            List<String> bucket;
            boolean fromSplit = !work.isEmpty();
            if (fromSplit) {
                bucket = work.pop();
            } else {
                int size = Math.min(sizer.current(), candidates.size() - cursor);
                bucket = new ArrayList<>(candidates.subList(cursor, cursor + size));
                cursor += size;
            }
            if (bucket.isEmpty()) {
                continue;
            }

            Optional<ProbeSender.Probe> probe = send(sender, bucket, probes);
            if (probe.isEmpty()) {
                // Transport failure. Assume the request was too large before assuming the
                // names mattered, and retry smaller.
                sizer.shrink();
                if (bucket.size() > 1) {
                    split(work, bucket);
                } else {
                    log.debug("dropping '" + bucket.get(0) + "': the request kept failing");
                    settled++;
                    progress.accept(settled);
                }
                continue;
            }

            if (baseline.matches(probe.get().features())) {
                // The entire bucket is eliminated by this one request.
                settled += bucket.size();
                observer.onEliminated(bucket.size());
                progress.accept(settled);
                if (!fromSplit) {
                    sizer.observe(true, probe.get().elapsedMillis());
                }
                continue;
            }

            if (!fromSplit) {
                sizer.observe(false, probe.get().elapsedMillis());
            }

            // Something changed. Splitting is expensive, so first check the change was
            // actually caused by these names and is repeatable.
            if (!isReproducible(sender, bucket, baseline, probes)) {
                baseline.add(probe.get().features());
                log.debug("folded an unrepeatable difference into the baseline; stable "
                        + "features now " + baseline.strength());
                if (baseline.strength() < config.minGroupStrength()) {
                    String reason = "the target became too unstable to continue after "
                            + settled + " candidates";
                    observer.onAborted(reason);
                    return new Result(discovered,
                            new Stats(candidates.size(), probes.value, discovered.size(),
                                    baseline.strength()), reason);
                }
                if (bucket.size() > 1) {
                    split(work, bucket);
                } else {
                    settled++;
                    progress.accept(settled);
                }
                continue;
            }

            if (bucket.size() == 1) {
                String name = bucket.get(0);
                settled++;
                progress.accept(settled);

                if (decoyBehavesTheSame(sender, name, config, baseline, probes)) {
                    // An invented name of the same shape provokes the same change, so the
                    // application is reacting to unknown input in general rather than to
                    // this name. Classic WAF and strict-allowlist behaviour, and the
                    // reason naive miners report entire wordlists.
                    log.debug("ignoring '" + name + "': an invented name behaves identically");
                    continue;
                }
                discovered.add(name);
                observer.onDiscovered(name, probe.get().evidence(),
                        baseline.differences(probe.get().features()));
                continue;
            }

            split(work, bucket);
        }

        return new Result(discovered,
                new Stats(candidates.size(), probes.value, discovered.size(), baseline.strength()),
                null);
    }

    /** Halves a bucket, pushing both halves so the search recurses depth-first. */
    private static void split(Deque<List<String>> work, List<String> bucket) {
        int middle = bucket.size() / 2;
        work.push(new ArrayList<>(bucket.subList(middle, bucket.size())));
        work.push(new ArrayList<>(bucket.subList(0, middle)));
    }

    /**
     * Samples the untouched request repeatedly so the group learns what moves on its own,
     * then sends batches of invented names so features that merely react to "extra input
     * exists" are demoted before mining starts.
     */
    private boolean establishBaseline(ProbeSender sender, Config config, ResponseGroup baseline,
                                      Cancellation cancellation, Counter probes) {
        int collected = 0;
        for (int i = 0; i < config.baselineSamples(); i++) {
            cancellation.check();
            Optional<ProbeSender.Probe> probe = send(sender, List.of(), probes);
            if (probe.isPresent()) {
                baseline.add(probe.get().features());
                collected++;
            }
        }
        if (collected == 0) {
            return false;
        }
        for (int i = 0; i < 2; i++) {
            cancellation.check();
            send(sender, inventedNames(config, 8, i), probes)
                    .ifPresent(p -> baseline.add(p.features()));
        }
        return true;
    }

    private boolean isReproducible(ProbeSender sender, List<String> bucket,
                                   ResponseGroup baseline, Counter probes) {
        Optional<ProbeSender.Probe> probe = send(sender, bucket, probes);
        return probe.isPresent() && !baseline.matches(probe.get().features());
    }

    private boolean decoyBehavesTheSame(ProbeSender sender, String realName, Config config,
                                        ResponseGroup baseline, Counter probes) {
        Optional<ProbeSender.Probe> probe =
                send(sender, List.of(decoyLike(realName, config.canary())), probes);
        return probe.isPresent() && !baseline.matches(probe.get().features());
    }

    private Optional<ProbeSender.Probe> send(ProbeSender sender, List<String> names, Counter probes) {
        probes.value++;
        return sender.send(names);
    }

    /** Names of a plausible shape that no application can already have. */
    private static List<String> inventedNames(Config config, int count, int salt) {
        Set<String> names = new LinkedHashSet<>();
        for (int i = 0; i < count; i++) {
            names.add(config.canary() + "zz" + salt + i);
        }
        return new ArrayList<>(names);
    }

    /** A name the same length and character class as {@code realName}, but invented. */
    static String decoyLike(String realName, String canary) {
        StringBuilder out = new StringBuilder(realName.length());
        for (int i = 0; i < realName.length(); i++) {
            char c = realName.charAt(i);
            if (Character.isDigit(c)) {
                out.append((char) ('0' + ((c - '0' + 4) % 10)));
            } else if (Character.isLetter(c)) {
                char base = Character.isUpperCase(c) ? 'A' : 'a';
                out.append((char) (base + ((c - base + 13) % 26)));
            } else {
                out.append(c);
            }
        }
        String decoy = out.toString();
        // Rotation is its own inverse over 13, so a name can map to itself.
        return decoy.equals(realName) ? canary.charAt(0) + decoy : decoy;
    }

    /** Mutable counter; a plain int cannot be captured by the helper methods. */
    private static final class Counter {
        private int value;
    }
}
