package com.ffffff.miner.core;

/**
 * Every kind of finding the extension can raise, from both merged tools.
 *
 * <p>A closed enum rather than an open registry: both engines live in this repository,
 * and a fixed set gives the UI a stable filter list, the exporters stable identifiers,
 * and the store a stable on-disk representation. The {@link #id()} is what is persisted -
 * renaming a constant is therefore a breaking change to stored data, so don't.
 */
public enum FindingType {

    // ---- param-miner lineage -------------------------------------------------
    SECRET_INPUT("param.secret-input", "Secret input", Group.PARAM_MINING,
            Severity.INFORMATION, Confidence.FIRM),
    UNKEYED_PARAM("param.unkeyed", "Unkeyed parameter", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.FIRM),
    CACHE_POISONING("param.cache-poisoning", "Web cache poisoning", Group.PARAM_MINING,
            Severity.HIGH, Confidence.FIRM),
    FAT_GET("param.fat-get", "Fat GET cache poisoning", Group.PARAM_MINING,
            Severity.HIGH, Confidence.FIRM),
    NORMALISED_PARAM("param.normalised-param", "Normalised parameter in cache key", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.FIRM),
    NORMALISED_PATH("param.normalised-path", "Normalised path in cache key", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.FIRM),
    PARAM_CLOAKING("param.cloaking", "Parameter cloaking", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.FIRM),
    INPUT_TRANSFORMATION("param.input-transformation", "Input transformation", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.FIRM),
    HEADER_MUTATION("param.header-mutation", "Header smuggling mutation", Group.PARAM_MINING,
            Severity.INFORMATION, Confidence.FIRM),
    SCOPED_SSRF("param.scoped-ssrf", "Scoped SSRF", Group.PARAM_MINING,
            Severity.HIGH, Confidence.TENTATIVE),
    SERVER_SIDE_INJECTION("param.server-side-injection", "Server-side injection", Group.PARAM_MINING,
            Severity.HIGH, Confidence.TENTATIVE),
    PORT_DOS("param.port-dos", "Unkeyed port denial of service", Group.PARAM_MINING,
            Severity.MEDIUM, Confidence.TENTATIVE),

    // ---- js-miner lineage ----------------------------------------------------
    SECRETS("js.secrets", "Secrets / credentials", Group.JS_ANALYSIS,
            Severity.MEDIUM, Confidence.TENTATIVE),
    SUBDOMAINS("js.subdomains", "Subdomains", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    CLOUD_URLS("js.cloud-urls", "Cloud resources", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    API_ENDPOINTS("js.api-endpoints", "API endpoints", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    DEPENDENCY_CONFUSION("js.dependency-confusion", "Dependency confusion", Group.JS_ANALYSIS,
            Severity.HIGH, Confidence.CERTAIN),
    DEPENDENCY_ORG_MISSING("js.dependency-org-missing", "Dependency organisation not found", Group.JS_ANALYSIS,
            Severity.HIGH, Confidence.CERTAIN),
    DEPENDENCY_NON_NPM("js.dependency-non-npm", "Non-NPM registry dependency", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    DEPENDENCIES("js.dependencies", "Dependencies", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    SOURCE_MAP("js.source-map", "JavaScript source map", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    NODE_MODULES_PATH("js.node-modules-path", "Disclosed node_modules path", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),
    STATIC_FILE_DUMP("js.static-file-dump", "Static files dumped", Group.JS_ANALYSIS,
            Severity.INFORMATION, Confidence.CERTAIN),

    // ---- housekeeping --------------------------------------------------------
    /** Summary of what content a host actually serves, and what will be analysed. */
    CONTENT_INVENTORY("core.content-inventory", "Content inventory", Group.UTILITY,
            Severity.INFORMATION, Confidence.CERTAIN),

    /**
     * A scan could not complete. Surfaced as a finding on purpose: a silently skipped
     * check reads as "nothing to see here", which is worse than a visible failure.
     */
    SCAN_ERROR("core.scan-error", "Scan error", Group.UTILITY,
            Severity.INFORMATION, Confidence.CERTAIN);

    /** Coarse grouping, used by the UI filters and the context menu. */
    public enum Group {
        PARAM_MINING("Parameter mining"),
        JS_ANALYSIS("JavaScript analysis"),
        UTILITY("Utility");

        private final String displayName;

        Group(String displayName) {
            this.displayName = displayName;
        }

        public String displayName() {
            return displayName;
        }
    }

    private final String id;
    private final String title;
    private final Group group;
    private final Severity defaultSeverity;
    private final Confidence defaultConfidence;

    FindingType(String id, String title, Group group,
                Severity defaultSeverity, Confidence defaultConfidence) {
        this.id = id;
        this.title = title;
        this.group = group;
        this.defaultSeverity = defaultSeverity;
        this.defaultConfidence = defaultConfidence;
    }

    /** Stable identifier written to disk and to exports. */
    public String id() {
        return id;
    }

    public String title() {
        return title;
    }

    public Group group() {
        return group;
    }

    public Severity defaultSeverity() {
        return defaultSeverity;
    }

    public Confidence defaultConfidence() {
        return defaultConfidence;
    }

    public static FindingType byId(String id, FindingType fallback) {
        for (FindingType t : values()) {
            if (t.id.equals(id)) {
                return t;
            }
        }
        return fallback;
    }
}
