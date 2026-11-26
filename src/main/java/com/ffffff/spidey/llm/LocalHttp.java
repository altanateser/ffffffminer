package com.ffffff.spidey.llm;

import java.io.IOException;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * The one HTTP client spidEy uses to talk to a local model, and the guarantees around it.
 *
 * <p>Two properties matter more than anything else here.
 *
 * <p><b>It must never be proxied.</b> {@code HttpClient.newHttpClient()} honours the
 * {@code http.proxyHost} and {@code socksProxyHost} system properties, and Burp extensions all
 * share one JVM - another extension calling {@code System.setProperty} is enough to reroute
 * these calls. Going through Burp's own HTTP API would be worse still: that traffic obeys
 * Burp's upstream and SOCKS settings, so on a SOCKS-configured engagement a call to
 * {@code localhost:11434} would be dialled from inside the client's network, and every prompt
 * would land in Burp's Logger. {@link HttpClient.Builder#NO_PROXY} settles both.
 *
 * <p><b>Local must actually mean local.</b> Pointing the base URL at a colleague's box or a
 * rented GPU turns "nothing leaves this machine" into a false claim made to a client, so the
 * host is resolved and checked before any prompt is sent.
 */
public final class LocalHttp {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(3);

    /**
     * Liveness probes get a short timeout; generation deliberately gets none.
     *
     * <p>A cold 30B model legitimately takes 10 s to load and another 45 s to prefill a long
     * prompt. A request timeout would abort exactly the calls worth waiting for, so
     * cancellation is the user-facing abort instead.
     */
    private static final Duration PROBE_TIMEOUT = Duration.ofSeconds(4);

    private final HttpClient client;

    public LocalHttp() {
        this.client = HttpClient.newBuilder()
                .proxy(HttpClient.Builder.NO_PROXY)
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
    }

    /**
     * True when the host resolves to a loopback or link-local address.
     *
     * <p>Checked against the resolved address rather than the spelling of the hostname,
     * because {@code localhost} can be redefined and a hostname can resolve anywhere.
     */
    public static boolean isLoopback(String baseUrl) {
        try {
            String host = URI.create(baseUrl).getHost();
            if (host == null) {
                return false;
            }
            for (InetAddress address : InetAddress.getAllByName(host)) {
                if (!address.isLoopbackAddress()) {
                    return false;
                }
            }
            return true;
        } catch (UnknownHostException | IllegalArgumentException e) {
            return false;
        }
    }

    public String get(String url) {
        return send(HttpRequest.newBuilder(URI.create(url))
                .timeout(PROBE_TIMEOUT)
                .GET()
                .build());
    }

    /** A GET that reports failure as empty rather than as an exception. */
    public String getQuietly(String url) {
        try {
            return get(url);
        } catch (LlmException e) {
            return "";
        }
    }

    /** A POST with no request timeout - see {@link #PROBE_TIMEOUT}. */
    public String postJson(String url, String body) {
        return postJson(url, body, null);
    }

    /**
     * A POST that gives up after {@code timeout}, or never when it is null.
     *
     * <p>Giving up closes the connection, and Ollama stops generating when its client goes away
     * - so a timeout frees the GPU as well as the tester.
     */
    public String postJson(String url, String body, Duration timeout) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(URI.create(url))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (timeout != null) {
            builder.timeout(timeout);
        }
        return send(builder.build());
    }

    /** A POST that reports an HTTP error status as empty, for optional endpoints. */
    public String postJsonQuietly(String url, String body) {
        try {
            return postJson(url, body);
        } catch (LlmException e) {
            return "";
        }
    }

    private String send(HttpRequest request) {
        try {
            HttpResponse<String> response = client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                throw new LlmException(request.uri() + " returned HTTP " + response.statusCode()
                        + ": " + abbreviate(response.body()));
            }
            return response.body();
        } catch (java.net.http.HttpTimeoutException e) {
            Duration limit = request.timeout().orElse(Duration.ZERO);
            String within = limit.toSeconds() < 60 ? limit.toSeconds() + " s" : limit.toMinutes() + " min";
            throw new LlmException("no answer within " + within + ", so the request was stopped", e);
        } catch (IOException e) {
            throw new LlmException("cannot reach " + request.uri() + " (" + e.getMessage()
                    + "). Is the backend running?", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LlmException("cancelled", e);
        }
    }

    private static String abbreviate(String body) {
        if (body == null) {
            return "";
        }
        String oneLine = body.replace('\n', ' ').strip();
        return oneLine.length() <= 300 ? oneLine : oneLine.substring(0, 299) + "…";
    }
}
