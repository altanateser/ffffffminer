package com.ffffff.spidey.live;

import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.normalize.BodyRetention;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * Every exchange spidEy currently knows about, held so it can be re-analysed at any moment.
 *
 * <p>Filled two ways: wholesale by "Analyze history", and one exchange at a time by live mode as
 * the tester browses. Both go through the same {@link BodyRetention}, which is what makes
 * keeping a corpus resident affordable at all - response bodies are kept only where a detector
 * can ever read them, so memory stays flat however long the session runs.
 *
 * <p>Thread-safe by monitor. Writers are the proxy thread (via live mode) and the analysis
 * worker; both are brief, so contention is not a concern worth more machinery than this.
 */
public final class LiveCorpus {

    /**
     * Upper bound on exchanges held.
     *
     * <p>Beyond this, new exchanges are counted and dropped rather than evicting old ones.
     * Eviction would silently change endpoints the tester has already worked; refusing new
     * traffic is visible and reported.
     */
    public static final int MAX_EXCHANGES = 200_000;

    private final List<HttpExchange> exchanges = new ArrayList<>();
    private final Map<String, HttpExchange> byId = new HashMap<>();
    private final BodyRetention retention = new BodyRetention();
    private final int capacity;
    private long version;
    private long refused;

    public LiveCorpus() {
        this(MAX_EXCHANGES);
    }

    LiveCorpus(int capacity) {
        this.capacity = capacity;
    }

    /**
     * Adds one exchange.
     *
     * @return true if it was new and accepted; false for a duplicate id or a full corpus
     */
    public synchronized boolean offer(HttpExchange exchange) {
        if (byId.containsKey(exchange.id())) {
            return false;
        }
        if (exchanges.size() >= capacity) {
            refused++;
            return false;
        }
        HttpExchange admitted = retention.admit(exchange);
        exchanges.add(admitted);
        byId.put(admitted.id(), admitted);
        version++;
        return true;
    }

    /** A copy safe to analyse while traffic keeps arriving. */
    public synchronized List<HttpExchange> snapshot() {
        return List.copyOf(exchanges);
    }

    public synchronized Optional<HttpExchange> get(String id) {
        return Optional.ofNullable(byId.get(id));
    }

    public synchronized Map<String, HttpExchange> byId() {
        return Map.copyOf(byId);
    }

    public synchronized int size() {
        return exchanges.size();
    }

    /** Increments on every accepted exchange; lets a reader tell whether anything changed. */
    public synchronized long version() {
        return version;
    }

    /** Exchanges turned away because the corpus was full. Shown to the tester when non-zero. */
    public synchronized long refused() {
        return refused;
    }

    public synchronized long retainedBodyBytes() {
        return retention.keptBytes();
    }
}
