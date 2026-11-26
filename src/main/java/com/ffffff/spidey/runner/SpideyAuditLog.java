package com.ffffff.spidey.runner;

import com.ffffff.spidey.probe.ProbeRequest;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Every request spidEy originated, and every one it declined to.
 *
 * <p>Not a debug log. On an engagement the question "what did your tool actually send?" has to
 * have a complete, exportable, timestamped answer, and it has to include the refusals - a log
 * that only records what was sent cannot demonstrate that anything was withheld.
 *
 * <p>Bounded, because a long session must not grow it without limit; the cap is generous
 * enough that hitting it is itself worth noticing, and it is reported when it does.
 */
public final class SpideyAuditLog {

    /** Entries retained. Beyond this the oldest are dropped and the count is reported. */
    public static final int MAX_ENTRIES = 20_000;

    public enum Outcome {
        SENT,
        REFUSED,
        FAILED,
        CANCELLED
    }

    public record Entry(Instant at, Outcome outcome, String method, String url,
                        int status, String reason, String source) {
    }

    private final List<Entry> entries = new CopyOnWriteArrayList<>();
    private volatile int dropped;

    public void sent(ProbeRequest request, int status, String source) {
        add(new Entry(Instant.now(), Outcome.SENT, request.method(), request.url(),
                status, request.reason(), source));
    }

    public void refused(ProbeRequest request, String reason, String source) {
        add(new Entry(Instant.now(), Outcome.REFUSED, request.method(), request.url(),
                0, reason, source));
    }

    public void failed(ProbeRequest request, String reason, String source) {
        add(new Entry(Instant.now(), Outcome.FAILED, request.method(), request.url(),
                0, reason, source));
    }

    private void add(Entry entry) {
        entries.add(entry);
        while (entries.size() > MAX_ENTRIES) {
            entries.remove(0);
            dropped++;
        }
    }

    public List<Entry> entries() {
        return List.copyOf(entries);
    }

    public int dropped() {
        return dropped;
    }

    public long countOf(Outcome outcome) {
        return entries.stream().filter(e -> e.outcome() == outcome).count();
    }

    public void clear() {
        entries.clear();
        dropped = 0;
    }

    /** Tab-separated, so it pastes into a report or a spreadsheet as-is. */
    public String toDelimitedText() {
        StringBuilder out = new StringBuilder(entries.size() * 96);
        out.append("time\toutcome\tmethod\turl\tstatus\treason\tsource\n");
        for (Entry entry : entries) {
            out.append(entry.at()).append('\t')
                    .append(entry.outcome()).append('\t')
                    .append(entry.method()).append('\t')
                    .append(entry.url()).append('\t')
                    .append(entry.status() == 0 ? "" : entry.status()).append('\t')
                    .append(entry.reason().replace('\t', ' ')).append('\t')
                    .append(entry.source()).append('\n');
        }
        if (dropped > 0) {
            out.append("# ").append(dropped).append(" older entries dropped at the ")
                    .append(MAX_ENTRIES).append("-entry cap\n");
        }
        return out.toString();
    }

    /** A one-line summary for the toolbar. */
    public String summary() {
        List<Entry> snapshot = new ArrayList<>(entries);
        long sent = snapshot.stream().filter(e -> e.outcome() == Outcome.SENT).count();
        long refused = snapshot.stream().filter(e -> e.outcome() == Outcome.REFUSED).count();
        long failed = snapshot.stream().filter(e -> e.outcome() == Outcome.FAILED).count();
        return sent + " sent, " + refused + " refused, " + failed + " failed";
    }
}
