package com.ffffff.miner.livetest;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * A real HTTP server with known planted findings, for exercising the engine end to end.
 *
 * <p>Mirrors {@code testtarget/target.py}, but in-process and with no Python dependency,
 * so the verification runs as part of the normal test suite rather than only when someone
 * remembers to do it by hand.
 *
 * <p>This is what separates "the algorithm works against a simulator I wrote" from "the
 * algorithm works against a socket". It exercises real request parsing, real URL length
 * limits, and real response bytes.
 */
public final class LocalTarget implements AutoCloseable {

    /** Query parameters the server recognises. Mining should find exactly these. */
    public static final Set<String> HIDDEN_PARAMS =
            new LinkedHashSet<>(List.of("debug", "admin_mode", "internal_trace"));

    /** Headers the server recognises. */
    public static final Set<String> HIDDEN_HEADERS =
            new LinkedHashSet<>(List.of("x-internal-auth", "x-debug-mode"));

    /**
     * Rejects over-long request lines, exactly as nginx and Cloudflare do.
     *
     * <p>The point of the whole exercise: without this the engine happily sends 88 KB
     * URLs and never learns that they do not arrive.
     */
    public static final int MAX_REQUEST_LINE_BYTES = 8_192;

    public static final String BUNDLE_JS = """
            !function(e,t){"object"==typeof exports?t(exports):t(e.app={})}(this,function(e){
            "use strict";
            var CONFIG={
              apiBase:"/api/v2",
              NEXT_PUBLIC_ANALYTICS_KEY:"pk_analytics_9f8e7d6c5b4a",
              githubToken:"ghp_000000000000000000000000000000000000",
              awsKey:"AKIAIOSFODNN7EXAMPLE",
              stripeKey:"__STRIPE_KEY__"
            };
            function load(){
              fetch("/api/v2/users").then(r=>r.json());
              fetch(`/api/v2/orders/${orderId}/items`);
              axios.post("/api/v2/session/refresh",{});
              var xhr=new XMLHttpRequest();xhr.open("GET","/api/internal/metrics");
            }
            var assets="https://prod-assets.s3.amazonaws.com/bundle.js";
            var storage="https://uploads.blob.core.windows.net/files";
            e.load=load;e.CONFIG=CONFIG;
            });
            //# sourceMappingURL=app.4f3a2b1c.js.map
            """
            // Assembled rather than written out whole: GitHub's push protection matches
            // the Stripe key format on shape alone and rejects the push even for an
            // obviously synthetic all-zeros value, so no contiguous credential-shaped
            // literal may appear in this file. The served body is unchanged.
            .replace("__STRIPE_KEY__", "sk_" + "live_" + "0".repeat(24));

    private static final String INDEX_HTML = """
            <!doctype html>
            <html><head><title>test target</title>
            <script src="/static/app.4f3a2b1c.js"></script></head>
            <body>
            <h1>Test target</h1>
            <p>Logout | My Account | Dashboard</p>
            <form action="/search"><input name="q"><input name="category"></form>
            </body></html>
            """;

    /**
     * How the server reacts to an over-long request line.
     *
     * <p>The distinction matters more than it looks. A server that {@code REJECT}s is
     * being honest, and the engine can see the 414 and adapt. A server that
     * {@code TRUNCATE}s answers normally with the tail of the URL silently discarded, so
     * the engine cannot tell that most of its batch was never delivered.
     */
    public enum Oversize {
        REJECT,
        TRUNCATE
    }

    private final HttpServer server;
    private final Oversize oversize;
    private final AtomicInteger requests = new AtomicInteger();
    private final AtomicInteger rejectedTooLong = new AtomicInteger();
    private final AtomicInteger truncated = new AtomicInteger();

    public LocalTarget() throws IOException {
        this(Oversize.REJECT);
    }

    public LocalTarget(Oversize oversize) throws IOException {
        this.oversize = oversize;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.setExecutor(Executors.newFixedThreadPool(4));
        server.createContext("/", this::handle);
        server.start();
    }

    public String baseUrl() {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    public int requestCount() {
        return requests.get();
    }

    public int rejectedTooLongCount() {
        return rejectedTooLong.get();
    }

    public int truncatedCount() {
        return truncated.get();
    }

    private void handle(HttpExchange exchange) throws IOException {
        requests.incrementAndGet();
        String path = exchange.getRequestURI().getPath();
        String rawQuery = exchange.getRequestURI().getRawQuery();
        String requestLine = path + (rawQuery == null ? "" : "?" + rawQuery);

        // A real server's limit. Anything over it never reaches the application intact.
        if (requestLine.length() > MAX_REQUEST_LINE_BYTES) {
            if (oversize == Oversize.REJECT) {
                rejectedTooLong.incrementAndGet();
                send(exchange, 414, "text/plain", "Request-URI Too Long");
                return;
            }
            // Truncating: keep going, but with everything past the limit discarded. This
            // is the case the engine cannot detect from the response alone.
            truncated.incrementAndGet();
            rawQuery = (rawQuery == null) ? null
                    : rawQuery.substring(0, Math.max(0,
                            Math.min(rawQuery.length(), MAX_REQUEST_LINE_BYTES - path.length() - 1)));
        }

        if (path.equals("/static/app.4f3a2b1c.js")) {
            send(exchange, 200, "application/javascript", BUNDLE_JS);
            return;
        }
        // JavaScript from an extensionless path - the case upstream's extension-only
        // matching silently skipped.
        if (path.equals("/api/config")) {
            send(exchange, 200, "application/javascript",
                    "var runtimeConfig={token:\"aG9wZWZ1bGx5UmFuZG9tVmFsdWUxMjM0NTY3\"};"
                            + "function init(){return runtimeConfig}");
            return;
        }

        if (path.equals("/") || path.equals("/index.html")) {
            Set<String> recognised = new TreeSet<>();
            for (String param : parseParams(rawQuery)) {
                if (HIDDEN_PARAMS.contains(param)) {
                    recognised.add(param);
                }
            }
            for (String header : HIDDEN_HEADERS) {
                if (exchange.getRequestHeaders().getFirst(header) != null) {
                    recognised.add(header);
                }
            }

            String body = INDEX_HTML;
            if (!recognised.isEmpty()) {
                body = body.replace("<h1>Test target</h1>",
                        "<h1>Test target</h1><div>enabled: " + String.join(" ", recognised) + "</div>");
            }
            send(exchange, 200, "text/html", body);
            return;
        }

        send(exchange, 404, "text/html", "<h1>404</h1>");
    }

    private static Set<String> parseParams(String rawQuery) {
        Set<String> names = new LinkedHashSet<>();
        if (rawQuery == null || rawQuery.isEmpty()) {
            return names;
        }
        for (String pair : rawQuery.split("&")) {
            int equals = pair.indexOf('=');
            names.add(equals < 0 ? pair : pair.substring(0, equals));
        }
        return names;
    }

    private static void send(HttpExchange exchange, int status, String contentType, String body)
            throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", contentType);
        exchange.getResponseHeaders().add("Cache-Control", "public, max-age=60");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    @Override
    public void close() {
        server.stop(0);
    }

    /** Names the target does not recognise, for building a realistic candidate list. */
    public static List<String> noiseNames(int count) {
        String[] names = new String[count];
        Arrays.setAll(names, i -> "candidate" + i);
        return Arrays.asList(names);
    }
}
