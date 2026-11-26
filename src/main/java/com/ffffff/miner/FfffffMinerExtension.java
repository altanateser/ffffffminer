package com.ffffff.miner;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;

/**
 * Burp entry point. Deliberately thin: all wiring lives in {@link MinerContext}.
 *
 * <p>A merged reimplementation of PortSwigger's param-miner and js-miner on the Montoya
 * API, targeting Burp Suite Community.
 */
@SuppressWarnings("unused") // instantiated reflectively by Burp
public class FfffffMinerExtension implements BurpExtension {

    @Override
    public void initialize(MontoyaApi api) {
        try {
            MinerContext.bootstrap(api);
        } catch (Throwable t) {
            // Catch Throwable, not Exception: an unavailable API can surface as
            // NoClassDefFoundError, and an uncaught Error here kills the whole load
            // with no diagnostic beyond a stack trace in Burp's Errors tab.
            api.logging().logToError("Failed to initialise " + Branding.NAME, t);
        }
    }
}
