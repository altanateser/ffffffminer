package com.ffffff.spidey.adapter;

import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;
import com.ffffff.spidey.live.LiveSession;

import java.util.function.Consumer;

/**
 * Hands every proxied response to live mode, and gets out of the way.
 *
 * <p>Runs on Burp's proxy thread, in the path of every page the tester loads. So it maps,
 * enqueues and returns - no analysis, no I/O, no locks worth mentioning - and it never throws:
 * an exception here would surface as a broken page in the tester's browser. The response is
 * always passed on unchanged and Burp's own interception rules are left in charge.
 */
public final class LiveFeed implements ProxyResponseHandler {

    private final LiveSession session;
    private final Consumer<Throwable> onError;

    public LiveFeed(LiveSession session, Consumer<Throwable> onError) {
        this.session = session;
        this.onError = onError;
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        try {
            session.offer(ExchangeMapper.fromIntercepted(response));
        } catch (Throwable t) {
            try {
                onError.accept(t);
            } catch (Throwable ignored) {
                // Nothing safe left to do; the response still goes through.
            }
        }
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        return ProxyResponseToBeSentAction.continueWith(response);
    }
}
