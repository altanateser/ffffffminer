package com.ffffff.spidey.lab;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * spidEy lab: a practice target with every surface spidEy's skills look for.
 *
 * <p><b>Everything here is simulated.</b> It binds to 127.0.0.1 only. Nothing executes, nothing
 * reads a file, nothing queries a database, nothing fetches a URL. It answers <em>the way</em> a
 * vulnerable application would answer - a SQL error string when a quote arrives, a passwd-shaped
 * line when a path contains {@code ../} - so that detection, probes and the attack runner have
 * something real to observe. All of it is canned text.
 *
 * <p>Every surface is reachable through plain links and HTML forms, no JavaScript, so a tester can
 * exercise the whole thing by hand in a browser proxied through Burp and watch spidEy's live mode
 * map it.
 *
 * <p>Run it with {@code ./build.sh lab} (port 8088), or start it in-process from a test.
 */
public final class SpideyLab implements AutoCloseable {

    /** The session cookie value tests can use without logging in. */
    public static final String TEST_SESSION = "lab-session-1";

    private static final String CSP = "default-src 'self'; script-src 'self' 'unsafe-inline' "
            + "https://cdn.lab.invalid; object-src 'none'";

    private static final List<String> PRODUCTS = List.of("red-shoes", "blue-hat", "green-sock",
            "grey-tie", "pink-bag", "teal-coat", "black-belt", "white-cap", "brown-boot", "navy-scarf");

    private static final Map<Integer, String[]> USERS = Map.of(
            1001, new String[]{"Ada Lovelace", "ada@lab.invalid", "user"},
            1002, new String[]{"Grace Hopper", "grace.hopper@lab.invalid", "user"},
            1003, new String[]{"Alan Turing", "alan@lab.invalid", "admin"});

    /** One request as the lab received it. */
    public record Seen(String method, String path, String query, String body) {
    }

    private final HttpServer server;
    private final List<Seen> seen = new CopyOnWriteArrayList<>();

    public SpideyLab(int port) throws IOException {
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), port), 0);
        server.createContext("/", this::route);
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

    @Override
    public void close() {
        server.stop(0);
    }

    // ------------------------------------------------------------------ routing

    private void route(HttpExchange ex) throws IOException {
        String body;
        try (InputStream in = ex.getRequestBody()) {
            body = new String(in.readAllBytes(), StandardCharsets.ISO_8859_1);
        }
        String path = ex.getRequestURI().getRawPath();
        String query = ex.getRequestURI().getRawQuery() == null ? "" : ex.getRequestURI().getRawQuery();
        String method = ex.getRequestMethod();
        seen.add(new Seen(method, path, query, body));
        Map<String, String> q = params(query);

        try {
            // CORS middleware runs before authentication, as it does in most frameworks, so a
            // reflected Origin is visible even on a 401.
            if (path.startsWith("/api/v2/")) {
                cors(ex);
            }
            if (method.equals("OPTIONS")) {
                ex.getResponseHeaders().add("Allow", "GET, POST, PUT, DELETE, OPTIONS");
                send(ex, 204, "text/plain", "");
                return;
            }
            switch (path) {
                case "/" -> html(ex, home());
                case "/login" -> login(ex, method, body);
                case "/dashboard" -> {
                    if (requireSession(ex)) {
                        html(ex, dashboard());
                    }
                }
                case "/robots.txt" -> send(ex, 200, "text/plain",
                        "User-agent: *\nDisallow: /admin\nDisallow: /backup/\nDisallow: /api/v2/internal/\n");
                case "/.git/HEAD" -> send(ex, 200, "text/plain", "ref: refs/heads/main\n");
                case "/.env" -> send(ex, 200, "text/plain",
                        "# simulated - nothing here is real\nAPP_ENV=lab\nAPP_KEY=lab-not-a-real-secret\n"
                                + "DB_PASSWORD=lab-not-a-real-secret\n");
                case "/openapi.json" -> send(ex, 200, "application/json", openApi());
                case "/actuator" -> send(ex, 200, "application/json",
                        "{\"_links\":{\"self\":{\"href\":\"/actuator\"},\"health\":{\"href\":\"/actuator/health\"},"
                                + "\"env\":{\"href\":\"/actuator/env\"},\"heapdump\":{\"href\":\"/actuator/heapdump\"}}}");
                case "/static/app.js" -> send(ex, 200, "application/javascript",
                        "console.log('spidEy lab');\n//# sourceMappingURL=app.js.map\n");
                case "/static/app.js.map" -> send(ex, 200, "application/json",
                        "{\"version\":3,\"sources\":[\"src/app.ts\",\"src/api.ts\"],\"names\":[],\"mappings\":\"AAAA\"}");
                case "/graphql" -> graphql(ex, method, q, body);
                case "/download" -> download(ex, q);
                case "/fetch" -> fetch(ex, q);
                case "/account/email" -> {
                    if (requireSession(ex)) {
                        html(ex, "<p>Email changed (simulated). No anti-CSRF token was required.</p>");
                    }
                }
                case "/api/v2/checkout" -> {
                    if (requireSession(ex)) {
                        checkout(ex, body);
                    }
                }
                case "/api/v2/token" -> {
                    if (requireSession(ex)) {
                        json(ex, 200, "{\"access_token\":\"" + fakeJwt() + "\",\"token_type\":\"Bearer\"}");
                    }
                }
                case "/api/v2/me" -> {
                    if (requireSession(ex)) {
                        json(ex, 200, userJson(1001, ""));
                    }
                }
                default -> {
                    if (path.startsWith("/shop/product/")) {
                        html(ex, "<h1>" + path.substring("/shop/product/".length()) + "</h1><a href=\"/\">home</a>");
                    } else if (path.matches("/api/v[12]/users/\\d+")) {
                        if (requireSession(ex)) {
                            users(ex, method, path, q, body);
                        }
                    } else if (path.matches("/api/v2/profile/\\d+/avatar")) {
                        if (requireSession(ex)) {
                            avatar(ex, body);
                        }
                    } else {
                        send(ex, 404, "text/plain", "not found");
                    }
                }
            }
        } catch (RuntimeException e) {
            send(ex, 500, "text/plain", "lab error: " + e.getMessage());
        }
    }

    // ------------------------------------------------------------------ handlers

    private void login(HttpExchange ex, String method, String body) throws IOException {
        if (method.equals("POST")) {
            ex.getResponseHeaders().add("Set-Cookie", "session=" + TEST_SESSION + "; Path=/; HttpOnly");
            ex.getResponseHeaders().add("Location", "/dashboard");
            send(ex, 302, "text/plain", "");
            return;
        }
        html(ex, "<h1>Log in</h1><form method=\"POST\" action=\"/login\">"
                + "<input name=\"username\" value=\"ada\"><input name=\"password\" type=\"password\" value=\"lab\">"
                + "<button>Log in</button></form><p>Any credentials work. Simulated.</p>");
    }

    private void users(HttpExchange ex, String method, String path, Map<String, String> q, String body)
            throws IOException {
        int id = Integer.parseInt(path.substring(path.lastIndexOf('/') + 1));
        if (method.equals("GET")) {
            String fields = q.getOrDefault("fields", "");
            if (fields.contains("'")) {
                send(ex, 500, "text/html", "<h1>Error</h1>You have an error in your SQL syntax near '"
                        + fields.replace("<", "") + "' at line 1 (simulated)");
                return;
            }
            // Simulated broken object-level authorisation: any id, no ownership check.
            json(ex, USERS.containsKey(id) ? 200 : 404, USERS.containsKey(id) ? userJson(id, fields) : "{\"error\":\"no such user\"}");
            return;
        }
        // POST/PUT: echoes what was "saved", including fields the client should not control.
        json(ex, 200, "{\"saved\":true,\"id\":" + id + ",\"received\":\"" + escape(body) + "\"}");
    }

    private void avatar(HttpExchange ex, String body) throws IOException {
        int at = body.indexOf("filename=\"");
        String name = at < 0 ? "unknown" : body.substring(at + 10, Math.max(at + 10, body.indexOf('"', at + 10)));
        // Nothing is stored. The response only reports where it would have gone.
        json(ex, 201, "{\"stored\":false,\"simulated\":true,\"url\":\"/uploads/" + escape(name) + "\"}");
    }

    private void graphql(HttpExchange ex, String method, Map<String, String> q, String body) throws IOException {
        String query = method.equals("GET") ? q.getOrDefault("query", "") : body;
        if (query.contains("__schema")) {
            json(ex, 200, "{\"data\":{\"__schema\":{\"types\":[{\"name\":\"Query\"},{\"name\":\"User\"},"
                    + "{\"name\":\"Order\"},{\"name\":\"Mutation\"}]}}}");
        } else if (query.contains("__typename")) {
            json(ex, 200, "{\"data\":{\"__typename\":\"Query\"}}");
        } else {
            json(ex, 200, "{\"data\":{\"me\":{\"id\":1001,\"email\":\"ada@lab.invalid\"}}}");
        }
    }

    private void download(HttpExchange ex, Map<String, String> q) throws IOException {
        String path = q.getOrDefault("path", "");
        if (path.contains("../") || path.contains("..\\")) {
            // Canned text shaped like /etc/passwd. No file is read.
            send(ex, 200, "text/plain", "root:x:0:0:root:/root:/bin/bash\n(simulated traversal response)\n");
            return;
        }
        send(ex, 200, "application/pdf", "%PDF-1.4 simulated invoice " + escape(path));
    }

    private void fetch(HttpExchange ex, Map<String, String> q) throws IOException {
        String url = q.getOrDefault("url", "");
        // Never fetches anything. Internal-looking targets get a different canned answer so the
        // difference is observable, which is all an SSRF test can see from outside.
        boolean internal = url.contains("127.0.0.1") || url.contains("localhost") || url.contains("169.254.");
        json(ex, 200, internal
                ? "{\"fetched\":true,\"simulated\":true,\"note\":\"internal address reached (simulated)\",\"body\":\"ok\"}"
                : "{\"fetched\":false,\"simulated\":true}");
    }

    private void checkout(HttpExchange ex, String body) throws IOException {
        Map<String, String> form = params(body);
        double price = parse(form.getOrDefault("price", "0"));
        long qty = (long) parse(form.getOrDefault("qty", "1"));
        // Trusts the client's price and accepts a negative quantity - simulated.
        json(ex, 200, "{\"order\":\"simulated\",\"total\":" + (price * qty) + ",\"currency\":\""
                + escape(form.getOrDefault("currency", "USD")) + "\"}");
    }

    private void cors(HttpExchange ex) {
        String origin = ex.getRequestHeaders().getFirst("Origin");
        if (origin != null) {
            ex.getResponseHeaders().add("Access-Control-Allow-Origin", origin);
            ex.getResponseHeaders().add("Access-Control-Allow-Credentials", "true");
        }
    }

    private boolean requireSession(HttpExchange ex) throws IOException {
        String cookie = ex.getRequestHeaders().getFirst("Cookie");
        String auth = ex.getRequestHeaders().getFirst("Authorization");
        if ((cookie != null && cookie.contains("session=" + TEST_SESSION)) || (auth != null && auth.startsWith("Bearer "))) {
            return true;
        }
        json(ex, 401, "{\"error\":\"login required\"}");
        return false;
    }

    // ------------------------------------------------------------------ pages

    private static String home() {
        StringBuilder out = new StringBuilder("<h1>spidEy lab</h1><p>A simulated practice target. "
                + "Nothing here is real.</p><ul>");
        out.append("<li><a href=\"/login\">Log in</a></li><li><a href=\"/dashboard\">Dashboard</a></li>");
        out.append("<li><a href=\"/static/app.js\">app.js</a></li>");
        for (String product : PRODUCTS) {
            out.append("<li><a href=\"/shop/product/").append(product).append("\">").append(product).append("</a></li>");
        }
        return out.append("</ul>").toString();
    }

    private static String dashboard() {
        return "<h1>Dashboard</h1><ul>"
                + "<li><a href=\"/api/v2/users/1001?fields=name,email\">My profile (API v2)</a></li>"
                + "<li><a href=\"/api/v1/users/1001\">My profile (API v1)</a></li>"
                + "<li><a href=\"/api/v2/me\">Who am I</a></li>"
                + "<li><a href=\"/api/v2/token\">Get an API token</a></li>"
                + "<li><a href=\"/download?path=invoices/2026-10.pdf\">Download invoice</a></li>"
                + "<li><a href=\"/fetch?url=https://cdn.lab.invalid/logo.png\">Fetch logo</a></li>"
                + "<li><a href=\"/graphql?query=%7Bme%7Bid%20email%7D%7D\">GraphQL: me</a></li>"
                + "</ul>"
                + "<form method=\"POST\" action=\"/api/v2/profile/1001/avatar\" enctype=\"multipart/form-data\">"
                + "<input type=\"file\" name=\"avatar\"><button>Upload avatar</button></form>"
                + "<form method=\"POST\" action=\"/account/email\"><input name=\"email\" value=\"ada@lab.invalid\">"
                + "<button>Change email</button></form>"
                + "<form method=\"POST\" action=\"/api/v2/users/1001\"><input name=\"name\" value=\"Ada\">"
                + "<input type=\"hidden\" name=\"role\" value=\"user\"><button>Save profile</button></form>"
                + "<form method=\"POST\" action=\"/api/v2/checkout\"><input type=\"hidden\" name=\"sku\" value=\"red-shoes\">"
                + "<input type=\"hidden\" name=\"price\" value=\"49.99\"><input name=\"qty\" value=\"1\">"
                + "<input type=\"hidden\" name=\"currency\" value=\"USD\"><button>Buy</button></form>";
    }

    private static String openApi() {
        return "{\"openapi\":\"3.0.0\",\"info\":{\"title\":\"spidEy lab\",\"version\":\"2\"},\"paths\":{"
                + "\"/api/v2/users/{userId}\":{\"get\":{},\"post\":{},\"delete\":{}},"
                + "\"/api/v2/me\":{\"get\":{}},"
                + "\"/api/v2/checkout\":{\"post\":{}},"
                + "\"/api/v2/admin/users\":{\"get\":{}},"
                + "\"/api/v2/internal/export\":{\"get\":{}}}}";
    }

    private static String userJson(int id, String fields) {
        String[] u = USERS.get(id);
        return "{\"id\":" + id + ",\"name\":\"" + u[0] + "\",\"email\":\"" + u[1] + "\",\"role\":\"" + u[2]
                + "\"" + (fields.isEmpty() ? "" : ",\"fields\":\"" + escape(fields) + "\"") + "}";
    }

    /** A JWT-shaped string. Unsigned and meaningless; the lab never verifies anything. */
    private static String fakeJwt() {
        java.util.Base64.Encoder b64 = java.util.Base64.getUrlEncoder().withoutPadding();
        return b64.encodeToString("{\"alg\":\"HS256\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + b64.encodeToString("{\"sub\":\"1001\",\"role\":\"user\",\"lab\":true}".getBytes(StandardCharsets.UTF_8))
                + ".c2ltdWxhdGVkLXNpZ25hdHVyZQ";
    }

    // ------------------------------------------------------------------ plumbing

    private static void html(HttpExchange ex, String content) throws IOException {
        ex.getResponseHeaders().add("Content-Security-Policy", CSP);
        send(ex, 200, "text/html; charset=utf-8", "<!doctype html><title>spidEy lab</title>" + content);
    }

    private static void json(HttpExchange ex, int status, String content) throws IOException {
        send(ex, status, "application/json", content);
    }

    private static void send(HttpExchange ex, int status, String type, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.getResponseHeaders().add("Content-Type", type);
        ex.getResponseHeaders().add("Server", "Apache/2.4.41 (Ubuntu)");
        ex.getResponseHeaders().add("X-Powered-By", "PHP/7.4.3");
        ex.getResponseHeaders().add("X-Spidey-Lab", "simulated");
        ex.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        if (bytes.length > 0) {
            ex.getResponseBody().write(bytes);
        }
        ex.close();
    }

    private static Map<String, String> params(String text) {
        Map<String, String> out = new LinkedHashMap<>();
        if (text == null || text.isEmpty()) {
            return out;
        }
        for (String pair : text.split("&")) {
            int eq = pair.indexOf('=');
            String k = URLDecoder.decode(eq < 0 ? pair : pair.substring(0, eq), StandardCharsets.UTF_8);
            String v = eq < 0 ? "" : URLDecoder.decode(pair.substring(eq + 1), StandardCharsets.UTF_8);
            out.putIfAbsent(k, v);
        }
        return out;
    }

    private static double parse(String text) {
        try {
            return Double.parseDouble(text);
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static String escape(String text) {
        return text.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", " ").replace("\r", " ");
    }

    /** {@code ./build.sh lab [port]} - runs until interrupted. */
    public static void main(String[] args) throws Exception {
        int port = args.length > 0 ? Integer.parseInt(args[0]) : 8088;
        SpideyLab lab = new SpideyLab(port);
        System.out.println("spidEy lab running at " + lab.origin() + "  (simulated, loopback only)");
        System.out.println("Browse it through Burp's proxy, then open the spidEy tab. Ctrl-C to stop.");
        Runtime.getRuntime().addShutdownHook(new Thread(lab::close));
        Thread.currentThread().join();
    }
}
