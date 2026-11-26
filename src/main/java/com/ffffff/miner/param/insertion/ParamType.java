package com.ffffff.miner.param.insertion;

/** Where in a request a guessed name is placed. */
public enum ParamType {
    QUERY("query parameter"),
    BODY_FORM("body parameter"),
    BODY_JSON("JSON key"),
    COOKIE("cookie"),
    HEADER("header");

    private final String displayName;

    ParamType(String displayName) {
        this.displayName = displayName;
    }

    public String displayName() {
        return displayName;
    }

    /**
     * Starting bucket size for this type.
     *
     * <p>Headers get far fewer names per request than query or body parameters: servers
     * and intermediaries enforce header-count and total-header-size limits, and blowing
     * through one produces a 400 that looks exactly like a discovery.
     */
    public int seedBucketSize() {
        return switch (this) {
            case BODY_FORM, BODY_JSON -> 128;
            case QUERY -> 64;
            case COOKIE -> 32;
            case HEADER -> 16;
        };
    }
}
