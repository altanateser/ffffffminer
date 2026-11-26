package com.ffffff.spidey.llm;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** A model call that never answers is stopped, and says why. */
class LocalHttpTimeoutTest {

    @Test
    @DisplayName("a backend that accepts and never answers is given up on at the time limit")
    void silentBackendTimesOut() throws Exception {
        try (ServerSocket server = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            Thread silent = new Thread(() -> {
                try (Socket s = server.accept()) {
                    Thread.sleep(10_000);
                } catch (Exception ignored) {
                    // The test is over.
                }
            });
            silent.setDaemon(true);
            silent.start();

            long started = System.nanoTime();
            LlmException e = assertThrows(LlmException.class, () -> new LocalHttp().postJson(
                    "http://127.0.0.1:" + server.getLocalPort() + "/api/chat", "{}", Duration.ofSeconds(1)));
            long took = (System.nanoTime() - started) / 1_000_000;

            assertTrue(e.getMessage().contains("no answer within 1 s"), e.getMessage());
            assertTrue(took < 5_000, "stopped near the limit, not after the backend gave up: " + took + " ms");
        }
    }
}
