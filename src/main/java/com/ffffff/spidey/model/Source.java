package com.ffffff.spidey.model;

/** Where an exchange came from. Governs whether spidEy is allowed to treat it as ground truth. */
public enum Source {
    /** Observed through Burp's proxy - the only source that reflects real application behaviour. */
    PROXY,
    /** Read from Burp's sitemap, which may include entries synthesised by a crawl. */
    SITEMAP,
    /** Replayed by the user in Repeater. */
    REPEATER,
    /** Sent by spidEy's own safe-active probe runner. */
    SPIDEY_PROBE,
    /** Sent by spidEy's per-item attack runner. */
    SPIDEY_ATTACK
}
