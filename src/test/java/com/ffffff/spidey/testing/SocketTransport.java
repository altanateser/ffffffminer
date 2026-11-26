package com.ffffff.spidey.testing;

import com.ffffff.miner.task.Cancellation;
import com.ffffff.spidey.probe.ProbeRequest;
import com.ffffff.spidey.runner.Transport;
import com.ffffff.spidey.runner.WireBytes;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * A {@link Transport} over plain sockets, standing in for Burp's in tests.
 *
 * <p>Encodes the body with the same {@link WireBytes} the Burp transport uses, so what arrives
 * at the test server is what would have arrived at the target.
 */
public final class SocketTransport implements Transport {

    /** Headers the JDK client refuses to set; it computes them itself. */
    private static final Set<String> RESTRICTED = Set.of(
            "host", "content-length", "connection", "expect", "upgrade", "transfer-encoding");

    private final HttpClient client = HttpClient.newBuilder()
            .proxy(HttpClient.Builder.NO_PROXY)
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .build();

    @Override
    public Response send(ProbeRequest request, Cancellation cancellation) {
        cancellation.check();
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(request.url()))
                .timeout(Duration.ofSeconds(10))
                .method(request.method(), request.body().isEmpty()
                        ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofByteArray(WireBytes.encode(request.body())));
        for (Map.Entry<String, String> header : request.headers().entrySet()) {
            if (!RESTRICTED.contains(header.getKey().toLowerCase(Locale.ROOT))) {
                builder.header(header.getKey(), header.getValue());
            }
        }
        long started = System.currentTimeMillis();
        try {
            HttpResponse<byte[]> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
            Map<String, String> headers = new LinkedHashMap<>();
            response.headers().map().forEach((k, v) -> headers.put(k, v.isEmpty() ? "" : v.get(0)));
            return new Response(response.statusCode(), response.body().length,
                    new String(response.body(), StandardCharsets.ISO_8859_1), headers,
                    System.currentTimeMillis() - started);
        } catch (java.io.IOException e) {
            return null;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        }
    }
}
