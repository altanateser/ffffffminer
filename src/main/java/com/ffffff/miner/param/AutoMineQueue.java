package com.ffffff.miner.param;

import com.ffffff.miner.core.ScanTarget;
import com.ffffff.miner.js.endpoints.DiscoveredEndpointSink;
import com.ffffff.miner.js.endpoints.EndpointExtractor;
import com.ffffff.miner.logging.MinerLog;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Turns endpoints found in JavaScript into parameter-mining targets.
 *
 * <p>This is the capability that only exists because the two tools were merged. js-miner
 * can read a bundle and list its endpoints but has no mining engine; param-miner can mine
 * an endpoint but never reads JavaScript, so someone has to copy URLs between them by
 * hand. Here the hand-off is a method call.
 *
 * <p>Three limits keep it from becoming a liability. Endpoints are de-duplicated across
 * the whole session, capped in total, and only queued for hosts already in scope - a
 * single large SPA can reference thousands of paths, and turning all of them into active
 * scans automatically would be indefensible.
 */
public final class AutoMineQueue implements DiscoveredEndpointSink {

    /** What to do with an endpoint judged worth mining. */
    @FunctionalInterface
    public interface Launcher {
        void mine(String url, ScanTarget source);
    }

    private final Set<String> alreadyQueued = new LinkedHashSet<>();
    private final AtomicLong queued = new AtomicLong();
    private final AtomicLong rejected = new AtomicLong();

    private final Launcher launcher;
    private final java.util.function.Predicate<String> inScope;
    private final MinerLog.Tagged log;
    private final int maxTotal;

    private volatile boolean enabled;

    /**
     * @param inScope  returns true if a URL may be actively scanned
     * @param maxTotal ceiling on endpoints queued for the whole session
     */
    public AutoMineQueue(Launcher launcher, java.util.function.Predicate<String> inScope,
                         int maxTotal, MinerLog.Tagged log) {
        this.launcher = launcher;
        this.inScope = inScope;
        this.maxTotal = maxTotal;
        this.log = log;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
        log.info("auto-mining of discovered endpoints is " + (enabled ? "on" : "off"));
    }

    public boolean isEnabled() {
        return enabled;
    }

    public long queuedCount() {
        return queued.get();
    }

    public long rejectedCount() {
        return rejected.get();
    }

    @Override
    public void discovered(ScanTarget source, List<EndpointExtractor.Endpoint> endpoints) {
        if (!enabled || endpoints.isEmpty()) {
            return;
        }
        List<String> toMine = new ArrayList<>();

        synchronized (alreadyQueued) {
            for (EndpointExtractor.Endpoint endpoint : endpoints) {
                if (alreadyQueued.size() >= maxTotal) {
                    // Say so once rather than silently stopping: a capped queue that looks
                    // like an empty one is how you conclude a site has no API surface.
                    if (alreadyQueued.size() == maxTotal) {
                        alreadyQueued.add("__capped__");
                        log.warn("auto-mine queue reached its cap of " + maxTotal
                                + " endpoints; further discoveries will not be mined");
                    }
                    return;
                }
                String absolute = absolutise(endpoint.value(), source);
                if (absolute == null) {
                    rejected.incrementAndGet();
                    continue;
                }
                if (!inScope.test(absolute)) {
                    // Actively probing something outside Burp's scope is not ours to do.
                    rejected.incrementAndGet();
                    continue;
                }
                if (alreadyQueued.add(absolute)) {
                    toMine.add(absolute);
                }
            }
        }

        for (String url : toMine) {
            queued.incrementAndGet();
            try {
                launcher.mine(url, source);
            } catch (RuntimeException e) {
                log.warn("could not queue " + url + " for mining", e);
            }
        }
        if (!toMine.isEmpty()) {
            log.info("queued " + toMine.size() + " newly discovered endpoint(s) for parameter mining");
        }
    }

    /**
     * Resolves an endpoint against the file it was found in.
     *
     * <p>Returns null for anything that is not a plain http(s) path - a template with an
     * unresolved placeholder, a protocol-relative reference to a third party, a mailto -
     * since guessing at those would produce requests to URLs that were never real.
     */
    static String absolutise(String endpoint, ScanTarget source) {
        if (endpoint == null || endpoint.isBlank()) {
            return null;
        }
        // A template placeholder means we do not know the real URL.
        if (endpoint.contains("{PARAM}") || endpoint.contains("${") || endpoint.contains("{{")) {
            return null;
        }
        try {
            URI base = URI.create(source.url());
            URI resolved = base.resolve(endpoint);
            String scheme = resolved.getScheme();
            if (scheme == null || !(scheme.equals("http") || scheme.equals("https"))) {
                return null;
            }
            if (resolved.getHost() == null) {
                return null;
            }
            return resolved.toString();
        } catch (RuntimeException e) {
            return null;
        }
    }
}
