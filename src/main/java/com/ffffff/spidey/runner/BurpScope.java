package com.ffffff.spidey.runner;

import burp.api.montoya.MontoyaApi;

/** Burp's own target scope. Any failure to answer is answered "out of scope". */
public final class BurpScope implements ScopeGate {

    private final MontoyaApi api;

    public BurpScope(MontoyaApi api) {
        this.api = api;
    }

    @Override
    public boolean inScope(String url) {
        try {
            return api.scope().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
