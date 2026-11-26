package com.ffffff.miner.js.endpoints;

import com.ffffff.miner.core.ScanTarget;

import java.util.List;

/**
 * Receives endpoints discovered in JavaScript so other subsystems can act on them.
 *
 * <p>This is the seam that makes merging the two tools worth more than running them side
 * by side: endpoints found by reading a bundle become parameter-mining targets with no
 * user action. Neither upstream tool can do this alone - js-miner has no mining engine,
 * and param-miner never reads JavaScript.
 *
 * <p>Implementations must be non-blocking; they are called from analyser threads.
 */
@FunctionalInterface
public interface DiscoveredEndpointSink {

    /**
     * @param source    the file the endpoints were found in, for scope and base-URL resolution
     * @param endpoints what was found, already filtered and de-duplicated
     */
    void discovered(ScanTarget source, List<EndpointExtractor.Endpoint> endpoints);

    /** A sink that ignores everything. The default until the param engine is wired in. */
    static DiscoveredEndpointSink ignoring() {
        return (source, endpoints) -> {
        };
    }
}
