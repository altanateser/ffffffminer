package com.ffffff.miner.core;

/**
 * The body of a scan. Implemented by engines, called by the menu and the UI.
 *
 * <p>Runs on a worker thread from the task pool, never on the EDT. Implementations must
 * check {@code request.handle().cancellation()} between units of work: Burp's
 * {@code sendRequest} is not interruptible, so cancellation is cooperative only.
 */
@FunctionalInterface
public interface ScanLauncher {

    void launch(ScanRequest request) throws Exception;
}
