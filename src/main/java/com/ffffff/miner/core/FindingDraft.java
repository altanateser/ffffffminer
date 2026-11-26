package com.ffffff.miner.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * What an engine emits. The pipeline turns a draft into a {@link Finding} by assigning an
 * identity and either creating a new record or merging into an existing one.
 *
 * <p>Engines never construct a {@code Finding} directly, so they cannot invent an id or
 * bypass deduplication.
 */
public final class FindingDraft {

    private final FindingType type;
    private final String title;
    private final Severity severity;
    private final Confidence confidence;
    private final String detail;
    private final List<Evidence> evidence;
    private final EvidenceRef ref;
    private final Map<String, String> attributes;
    private final String discriminator;

    private FindingDraft(Builder b) {
        this.type = b.type;
        this.title = (b.title == null || b.title.isBlank()) ? b.type.title() : b.title;
        this.severity = (b.severity == null) ? b.type.defaultSeverity() : b.severity;
        this.confidence = (b.confidence == null) ? b.type.defaultConfidence() : b.confidence;
        this.detail = (b.detail == null) ? "" : b.detail;
        this.evidence = List.copyOf(b.evidence);
        this.ref = b.ref;
        this.attributes = Map.copyOf(b.attributes);
        this.discriminator = (b.discriminator == null) ? "" : b.discriminator;
    }

    public static Builder of(FindingType type, EvidenceRef ref) {
        return new Builder(type, ref);
    }

    public FindingType type() {
        return type;
    }

    public String title() {
        return title;
    }

    public Severity severity() {
        return severity;
    }

    public Confidence confidence() {
        return confidence;
    }

    public String detail() {
        return detail;
    }

    public List<Evidence> evidence() {
        return evidence;
    }

    public EvidenceRef ref() {
        return ref;
    }

    public Map<String, String> attributes() {
        return attributes;
    }

    /**
     * Extra component of the identity, when one URL can legitimately produce several
     * findings of the same type - for example a discovered parameter name, so
     * {@code ?debug} and {@code ?admin} on the same endpoint stay distinct.
     */
    public String discriminator() {
        return discriminator;
    }

    /**
     * The identity of this finding. Two drafts with the same key are the same finding
     * seen twice, and merge rather than duplicating.
     *
     * <p>Query strings are excluded from the URL component on purpose: the same script
     * served as {@code app.js?v=1} and {@code app.js?v=2} is one finding, not two, and
     * cachebusters would otherwise multiply every result.
     */
    public String dedupKey() {
        return dedupKey(type, ref.url(), discriminator);
    }

    /**
     * Builds a dedup key. The one and only place the format is defined - it was
     * previously constructed in two places with separators that silently disagreed.
     *
     * <p>NUL separates the components because it cannot occur in a type id, a URL, or a
     * discriminator, so no value can forge a key boundary.
     */
    public static String dedupKey(FindingType type, String url, String discriminator) {
        return type.id() + KEY_SEPARATOR
                + Urls.withoutQuery(url) + KEY_SEPARATOR
                + (discriminator == null ? "" : discriminator);
    }

    private static final char KEY_SEPARATOR = '\u0000';

    public static final class Builder {
        private final FindingType type;
        private final EvidenceRef ref;
        private String title;
        private Severity severity;
        private Confidence confidence;
        private String detail;
        private final List<Evidence> evidence = new ArrayList<>();
        private final Map<String, String> attributes = new LinkedHashMap<>();
        private String discriminator;

        private Builder(FindingType type, EvidenceRef ref) {
            this.type = Objects.requireNonNull(type, "type");
            this.ref = Objects.requireNonNull(ref, "ref");
        }

        public Builder title(String title) {
            this.title = title;
            return this;
        }

        public Builder severity(Severity severity) {
            this.severity = severity;
            return this;
        }

        public Builder confidence(Confidence confidence) {
            this.confidence = confidence;
            return this;
        }

        public Builder detail(String detail) {
            this.detail = detail;
            return this;
        }

        public Builder evidence(Evidence e) {
            this.evidence.add(e);
            return this;
        }

        public Builder evidence(Iterable<Evidence> items) {
            items.forEach(this.evidence::add);
            return this;
        }

        public Builder attribute(String key, String value) {
            this.attributes.put(key, value);
            return this;
        }

        public Builder discriminator(String discriminator) {
            this.discriminator = discriminator;
            return this;
        }

        public FindingDraft build() {
            return new FindingDraft(this);
        }
    }
}
