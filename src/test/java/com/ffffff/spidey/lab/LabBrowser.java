package com.ffffff.spidey.lab;

import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Source;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

/**
 * Walks the lab the way a tester clicking through it in a browser would, and records each
 * request/response pair in the same shape Burp's proxy hands to spidEy.
 *
 * <p>Stands in for the proxy in tests: every exchange goes to a consumer as it happens, which is
 * exactly how live mode receives traffic in Burp.
 */
public final class LabBrowser {

    private final String origin;
    private final URI base;
    private final Consumer<HttpExchange> observer;
    private final HttpClient client = HttpClient.newBuilder()
            .proxy(HttpClient.Builder.NO_PROXY)
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(5))
            .build();
    private String cookie;
    private int sequence;

    public LabBrowser(String origin, Consumer<HttpExchange> observer) {
        this.origin = origin;
        this.base = URI.create(origin);
        this.observer = observer;
    }

    /** A complete session: browse anonymously, log in, use every feature once. */
    public List<HttpExchange> fullSession() {
        List<HttpExchange> out = new ArrayList<>();
        out.add(get("/"));
        for (String product : List.of("red-shoes", "blue-hat", "green-sock", "grey-tie", "pink-bag",
                "teal-coat", "black-belt", "white-cap", "brown-boot", "navy-scarf")) {
            out.add(get("/shop/product/" + product));
        }
        out.add(get("/static/app.js"));
        out.add(get("/login"));
        out.add(form("/login", "username=ada&password=lab"));
        out.addAll(authenticatedSession());
        return out;
    }

    /** Just the logged-in part, for tests that build traffic step by step. */
    public List<HttpExchange> authenticatedSession() {
        if (cookie == null) {
            cookie = "session=" + SpideyLab.TEST_SESSION;
        }
        List<HttpExchange> out = new ArrayList<>();
        out.add(get("/dashboard"));
        out.add(get("/api/v2/users/1001?fields=name,email"));
        out.add(get("/api/v1/users/1001"));
        out.add(get("/api/v2/me"));
        out.add(get("/api/v2/token"));
        out.add(get("/download?path=invoices/2026-10.pdf"));
        out.add(get("/fetch?url=https%3A%2F%2Fcdn.lab.invalid%2Flogo.png"));
        out.add(get("/graphql?query=%7Bme%7Bid%20email%7D%7D"));
        out.add(upload("/api/v2/profile/1001/avatar", "me.png"));
        out.add(form("/account/email", "email=ada%40lab.invalid"));
        out.add(form("/api/v2/users/1001", "name=Ada&role=user"));
        out.add(form("/api/v2/checkout", "sku=red-shoes&price=49.99&qty=1&currency=USD"));
        return out;
    }

    public HttpExchange get(String pathAndQuery) {
        return send("GET", pathAndQuery, null, "");
    }

    public HttpExchange form(String path, String body) {
        return send("POST", path, "application/x-www-form-urlencoded", body);
    }

    public HttpExchange upload(String path, String filename) {
        String boundary = "----spideylab";
        String body = "--" + boundary + "\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\""
                + filename + "\"\r\nContent-Type: image/png\r\n\r\nPNGDATA\r\n--" + boundary + "--\r\n";
        return send("POST", path, "multipart/form-data; boundary=" + boundary, body);
    }

    private HttpExchange send(String method, String pathAndQuery, String contentType, String body) {
        URI uri = base.resolve(pathAndQuery);
        List<Header> requestHeaders = new ArrayList<>();
        requestHeaders.add(new Header("Host", uri.getHost() + ":" + uri.getPort()));
        requestHeaders.add(new Header("User-Agent", "Mozilla/5.0 (spidEy lab browser)"));
        requestHeaders.add(new Header("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"));
        if (cookie != null) {
            requestHeaders.add(new Header("Cookie", cookie));
        }
        if (contentType != null) {
            requestHeaders.add(new Header("Content-Type", contentType));
            // Browsers send Origin on every POST.
            requestHeaders.add(new Header("Origin", origin));
        }

        HttpRequest.Builder builder = HttpRequest.newBuilder(uri).timeout(Duration.ofSeconds(10))
                .method(method, body.isEmpty() ? HttpRequest.BodyPublishers.noBody()
                        : HttpRequest.BodyPublishers.ofString(body, StandardCharsets.ISO_8859_1));
        for (Header h : requestHeaders) {
            if (!h.is("Host")) {
                builder.header(h.name(), h.value());
            }
        }
        try {
            HttpResponse<byte[]> response = client.send(builder.build(), HttpResponse.BodyHandlers.ofByteArray());
            List<Header> responseHeaders = new ArrayList<>();
            response.headers().map().forEach((k, vs) -> vs.forEach(v -> responseHeaders.add(new Header(k, v))));
            response.headers().firstValue("Set-Cookie").ifPresent(c -> cookie = c.split(";", 2)[0]);

            byte[] bytes = response.body();
            int head = Math.min(bytes.length, HttpExchange.BODY_HEAD_LIMIT);
            HttpExchange exchange = new HttpExchange(
                    "lab-" + (++sequence), Source.PROXY, Instant.now(), true,
                    method, uri.getHost(), uri.getPort(), false,
                    uri.getRawPath(), uri.getRawQuery() == null ? "" : uri.getRawQuery(),
                    requestHeaders, body, contentType == null ? "" : contentType,
                    response.statusCode(), responseHeaders,
                    new String(bytes, 0, head, StandardCharsets.ISO_8859_1),
                    response.headers().firstValue("Content-Type").orElse(""),
                    0L, bytes.length, null);
            observer.accept(exchange);
            return exchange;
        } catch (java.io.IOException e) {
            throw new IllegalStateException("lab request failed: " + method + " " + uri, e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(e);
        }
    }
}
