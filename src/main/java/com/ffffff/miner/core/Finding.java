package com.ffffff.miner.core;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A stored finding: a {@link FindingDraft} plus identity, timestamps and triage state.
 *
 * <p>Identity fields are immutable. The accumulating fields ({@code lastSeen},
 * {@code occurrences}, the evidence list) and the triage fields ({@code falsePositive},
 * {@code note}, {@code tags}) are mutable under the instance lock, because the same
 * finding legitimately gets re-observed and re-triaged over a session.
 */
public final class Finding {

    private final String id;
    private final String dedupKey;
    private final FindingType type;
    private final String title;
    private final String host;
    private final int port;
    private final boolean secure;
    private final String url;
    private final String discriminator;
    private final Instant firstSeen;

    private Severity severity;
    private Confidence confidence;
    private String detail;
    private final List<Evidence> evidence = new ArrayList<>();
    private final Map<String, String> attributes = new LinkedHashMap<>();
    private final Set<String> tags = new LinkedHashSet<>();
    private EvidenceRef ref;
    private Instant lastSeen;
    private int occurrences;
    private boolean falsePositive;
    private String note = "";

    private Finding(String id, String dedupKey, FindingDraft draft, Instant now) {
        this.id = id;
        this.dedupKey = dedupKey;
        this.type = draft.type();
        this.title = draft.title();
        this.ref = draft.ref();
        this.host = draft.ref().host();
        this.port = draft.ref().port();
        this.secure = draft.ref().secure();
        this.url = draft.ref().url();
        this.discriminator = draft.discriminator();
        this.firstSeen = now;
        this.lastSeen = now;
        this.occurrences = 1;
        this.severity = draft.severity();
        this.confidence = draft.confidence();
        this.detail = draft.detail();
        this.evidence.addAll(draft.evidence());
        this.attributes.putAll(draft.attributes());
    }

    public static Finding from(FindingDraft draft, Instant now) {
        String key = draft.dedupKey();
        return new Finding(shortId(key), key, draft, now);
    }

    /**
     * Folds a re-observation into this finding: bumps the counter, refreshes the
     * message reference, unions in any evidence not already present, and upgrades
     * severity or confidence if the new sighting is stronger.
     *
     * @param maxEvidence cap on retained evidence rows; a huge bundle can otherwise
     *                    produce tens of thousands for a single finding
     * @return true if anything actually changed, so the caller can skip a pointless write
     */
    public synchronized boolean merge(FindingDraft draft, Instant now, int maxEvidence) {
        occurrences++;
        lastSeen = now;
        boolean changed = false;

        // Prefer a live message: after a restart the stored ref has bytes but no Burp
        // object, and a fresh sighting can restore "send to Repeater".
        if (draft.ref().live().isPresent() && ref.live().isEmpty()) {
            ref = draft.ref();
            changed = true;
        }

        if (draft.severity().ordinal() < severity.ordinal()) {
            severity = draft.severity();
            changed = true;
        }
        if (draft.confidence().ordinal() < confidence.ordinal()) {
            confidence = draft.confidence();
            changed = true;
        }
        if (!draft.detail().isBlank() && !draft.detail().equals(detail)) {
            detail = draft.detail();
            changed = true;
        }

        Set<String> known = new LinkedHashSet<>();
        for (Evidence e : evidence) {
            known.add(e.value());
        }
        for (Evidence e : draft.evidence()) {
            if (evidence.size() >= maxEvidence) {
                break;
            }
            if (known.add(e.value())) {
                evidence.add(e);
                changed = true;
            }
        }

        for (Map.Entry<String, String> a : draft.attributes().entrySet()) {
            if (!a.getValue().equals(attributes.put(a.getKey(), a.getValue()))) {
                changed = true;
            }
        }
        return changed;
    }

    /** Stable 16-hex-character id derived from the dedup key. */
    static String shortId(String dedupKey) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(dedupKey.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash, 0, 8);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JDK spec", e);
        }
    }

    public String id() {
        return id;
    }

    public String dedupKey() {
        return dedupKey;
    }

    public FindingType type() {
        return type;
    }

    public String title() {
        return title;
    }

    public String host() {
        return host;
    }

    public int port() {
        return port;
    }

    public boolean secure() {
        return secure;
    }

    public String url() {
        return url;
    }

    public String authority() {
        return Urls.authority(host, port, secure);
    }

    /** Extra identity component; see {@link FindingDraft#discriminator()}. */
    public String discriminator() {
        return discriminator;
    }

    public Instant firstSeen() {
        return firstSeen;
    }

    public synchronized Severity severity() {
        return severity;
    }

    public synchronized Confidence confidence() {
        return confidence;
    }

    public synchronized String detail() {
        return detail;
    }

    public synchronized List<Evidence> evidence() {
        return List.copyOf(evidence);
    }

    public synchronized Map<String, String> attributes() {
        return Map.copyOf(attributes);
    }

    public synchronized EvidenceRef ref() {
        return ref;
    }

    public synchronized Instant lastSeen() {
        return lastSeen;
    }

    public synchronized int occurrences() {
        return occurrences;
    }

    public synchronized boolean isFalsePositive() {
        return falsePositive;
    }

    public synchronized void setFalsePositive(boolean value) {
        this.falsePositive = value;
    }

    public synchronized String note() {
        return note;
    }

    public synchronized void setNote(String note) {
        this.note = (note == null) ? "" : note;
    }

    public synchronized Set<String> tags() {
        return Set.copyOf(tags);
    }

    public synchronized void addTag(String tag) {
        tags.add(tag);
    }

    /**
     * Restores accumulated state loaded from disk.
     *
     * <p>Public only because the store lives in another package; it is not part of the
     * engine-facing contract. Engines report through {@code FindingSink} and never touch
     * this - calling it on a live finding would silently rewrite its history.
     */
    public synchronized void restore(Instant lastSeen, int occurrences, boolean falsePositive,
                                     String note, Set<String> tags) {
        this.lastSeen = lastSeen;
        this.occurrences = occurrences;
        this.falsePositive = falsePositive;
        this.note = (note == null) ? "" : note;
        this.tags.clear();
        if (tags != null) {
            this.tags.addAll(tags);
        }
    }

    @Override
    public String toString() {
        return id + " " + type.id() + " " + url;
    }
}
