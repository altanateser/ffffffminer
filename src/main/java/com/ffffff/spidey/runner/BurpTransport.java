package com.ffffff.spidey.runner;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.ffffff.miner.core.MinerHttpClient;
import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.probe.ProbeRequest;

import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The Burp side of {@link Transport}: one of only two classes in the runner that import Montoya.
 *
 * <p>Builds the request as raw bytes rather than through Montoya's URL builder, because the
 * attack runner's whole job is to send the request the application actually received with one
 * value changed. Header order, header casing, the session cookie and the exact body all survive,
 * and only the headers that must be recomputed are dropped.
 */
public final class BurpTransport implements Transport {

    /** Headers rebuilt from the request itself, so a stale copy must never be sent. */
    private static final Set<String> RECOMPUTED = Set.of(
            "host", "content-length", "transfer-encoding", "connection", "keep-alive",
            "proxy-connection", "upgrade", "te");

    private final MinerHttpClient http;
    private final int timeoutMs;

    public BurpTransport(MinerHttpClient http, int timeoutMs) {
        this.http = http;
        this.timeoutMs = timeoutMs;
    }

    @Override
    public Response send(ProbeRequest request, Cancellation cancellation) {
        URI uri = URI.create(request.url());
        boolean tls = "https".equalsIgnoreCase(uri.getScheme());
        int port = uri.getPort() > 0 ? uri.getPort() : (tls ? 443 : 80);
        HttpService service = HttpService.httpService(uri.getHost(), port, tls);

        HttpRequest built = HttpRequest.httpRequest(service, ByteArray.byteArray(raw(request, uri, port, tls)));

        long started = System.currentTimeMillis();
        Optional<HttpRequestResponse> response = http.send(built, uri.getHost(), timeoutMs,
                MinerHttpClient.Budget.unlimited(), cancellation);
        long millis = System.currentTimeMillis() - started;
        if (response.isEmpty()) {
            return null;
        }

        HttpRequestResponse exchange = response.get();
        Map<String, String> headers = new LinkedHashMap<>();
        int length = 0;
        try {
            if (exchange.response() != null) {
                for (var header : exchange.response().headers()) {
                    headers.putIfAbsent(header.name(), header.value());
                }
                length = exchange.response().body() == null ? 0 : exchange.response().body().length();
            }
        } catch (RuntimeException e) {
            // A malformed response still has a status worth reporting.
        }
        return new Response(MinerHttpClient.statusOf(exchange), length,
                MinerHttpClient.bodyOf(exchange), headers, millis);
    }

    /** The request as it will appear on the wire. */
    public static byte[] raw(ProbeRequest request, URI uri, int port, boolean tls) {
        byte[] body = WireBytes.encode(request.body());
        boolean defaultPort = (tls && port == 443) || (!tls && port == 80);

        StringBuilder head = new StringBuilder(512);
        head.append(request.method()).append(' ').append(request.path()).append(" HTTP/1.1\r\n");
        head.append("Host: ").append(uri.getHost()).append(defaultPort ? "" : ":" + port).append("\r\n");
        for (Map.Entry<String, String> header : request.headers().entrySet()) {
            String name = header.getKey();
            if (name.startsWith(":") || RECOMPUTED.contains(name.toLowerCase(Locale.ROOT))) {
                continue;
            }
            head.append(name).append(": ").append(header.getValue()).append("\r\n");
        }
        if (body.length > 0 || bodyExpected(request.method())) {
            head.append("Content-Length: ").append(body.length).append("\r\n");
        }
        head.append("\r\n");

        ByteArrayOutputStream out = new ByteArrayOutputStream(head.length() + body.length);
        byte[] headBytes = head.toString().getBytes(StandardCharsets.ISO_8859_1);
        out.write(headBytes, 0, headBytes.length);
        out.write(body, 0, body.length);
        return out.toByteArray();
    }

    private static boolean bodyExpected(String method) {
        return method.equals("POST") || method.equals("PUT") || method.equals("PATCH");
    }
}
