package com.ffffff.spidey.testing;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A tiny authenticated API on 127.0.0.1, for testing the runners over real sockets.
 *
 * <p>Every behaviour is simulated - nothing here executes, reads files or queries a database.
 * It answers the way a vulnerable application would answer, so the diffing logic has something
 * real to detect:
 *
 * <ul>
 *   <li>Everything under {@code /api/} requires {@code Cookie: session=valid}, else 401. This is
 *       what exposes a runner that forgets to carry the session.
 *   <li>{@code GET /api/users/{id}} returns a profile; a quote in {@code fields} returns a 500
 *       with a SQL error string.
 *   <li>{@code PUT /api/users/{id}} echoes the body back, so an added {@code is_admin} visibly
 *       changes the response.
 *   <li>{@code GET /public} needs no session.
 * </ul>
 *
 * <p>Every request received is recorded, so a test can assert on exactly what arrived.
 */
public final class MockApp implements AutoCloseable {

    /** One request as the server saw it. */
    public record Seen(String method, String path, String query, Map<String, List<String>> headers, String body) {

        public String header(String name) {
            for (Map.Entry<String, List<String>> e : headers.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name) && !e.getValue().isEmpty()) {
                    return e.getValue().get(0);
                }
            }
            return null;
        }
    }

    private final HttpServer server;
    private final List<Seen> seen = new CopyOnWriteArrayList<>();
    private volatile String validSession = "valid";

    public MockApp() throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    public String origin() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public int port() {
        return server.getAddress().getPort();
    }

    public List<Seen> seen() {
        return List.copyOf(seen);
    }

    public void clearSeen() {
        seen.clear();
    }

    /** Rotates the session, as a real application does when one expires. */
    public void expireSessions() {
        validSession = "rotated";
    }

    private void handle(HttpExchange exchange) throws IOException {
        String body;
        try (InputStream in = exchange.getRequestBody()) {
            body = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        String path = exchange.getRequestURI().getRawPath();
        String query = exchange.getRequestURI().getRawQuery() == null ? "" : exchange.getRequestURI().getRawQuery();
        Seen request = new Seen(exchange.getRequestMethod(), path, query,
                Map.copyOf(exchange.getRequestHeaders()), body);
        seen.add(request);

        if (path.equals("/public") || path.equals("/robots.txt")) {
            respond(exchange, 200, "text/plain", "public page");
            return;
        }
        if (path.startsWith("/api/")) {
            String cookie = request.header("Cookie");
            if (cookie == null || !cookie.contains("session=" + validSession)) {
                respond(exchange, 401, "application/json", "{\"error\":\"login required\"}");
                return;
            }
            if (path.startsWith("/api/users/") && exchange.getRequestMethod().equals("GET")) {
                String decoded = java.net.URLDecoder.decode(query, StandardCharsets.UTF_8);
                if (decoded.contains("'")) {
                    respond(exchange, 500, "text/html",
                            "<h1>Error</h1>You have an error in your SQL syntax near ''' at line 1");
                    return;
                }
                String id = path.substring("/api/users/".length());
                respond(exchange, 200, "application/json",
                        "{\"id\":" + id + ",\"name\":\"user" + id + "\",\"fields\":\"" + decoded + "\"}");
                return;
            }
            if (path.startsWith("/api/users/") && exchange.getRequestMethod().equals("PUT")) {
                respond(exchange, 200, "application/json", "{\"saved\":" + body + "}");
                return;
            }
        }
        respond(exchange, 404, "text/plain", "not found");
    }

    private static void respond(HttpExchange exchange, int status, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", type);
        exchange.sendResponseHeaders(status, bytes.length);
        exchange.getResponseBody().write(bytes);
        exchange.close();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
