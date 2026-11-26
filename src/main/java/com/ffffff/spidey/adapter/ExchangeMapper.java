package com.ffffff.spidey.adapter;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.HttpHeader;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Ids;
import com.ffffff.spidey.model.Source;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * The only place Montoya's message types cross into spidEy.
 *
 * <p>Everything downstream works on {@link HttpExchange}, which exists so the detection
 * engine can be tested without Burp. This class is the price of that, and it is deliberately
 * the whole price: nothing else in {@code normalize}, {@code skill}, {@code rules} or
 * {@code score} imports {@code burp.api.montoya}.
 *
 * <p>It also enforces the memory budget. A Burp message is a live handle that can pull a
 * multi-megabyte body back from disk; retaining tens of thousands of them is a gigabyte and
 * an OOM in Burp's own heap. Projecting to a capped, immutable summary at the boundary means
 * the analysis holds only what it needs, and the full bytes stay one {@code burpRef} lookup
 * away.
 */
public final class ExchangeMapper {

    private ExchangeMapper() {
    }

    /** Maps a proxy history entry, keeping Burp's own history id as the back-reference. */
    public static HttpExchange fromProxy(ProxyHttpRequestResponse entry) {
        HttpRequest request = entry.finalRequest();
        HttpResponse response = entry.hasResponse() ? entry.response() : null;
        Instant time = entry.time() == null ? Instant.EPOCH : entry.time().toInstant();
        return build("proxy-" + entry.id(), Source.PROXY, time, request, response,
                String.valueOf(entry.id()));
    }

    /**
     * Maps a response as it passes through the proxy, for live mode.
     *
     * <p>Ids live in their own {@code live-} namespace: Montoya documents {@code messageId()}
     * as unique per request/response pair, but not as equal to the history id. "Analyze
     * history" replaces the live corpus wholesale, so the two namespaces never accumulate
     * duplicates of each other.
     */
    public static HttpExchange fromIntercepted(burp.api.montoya.proxy.http.InterceptedResponse response) {
        return build("live-" + response.messageId(), Source.PROXY, Instant.now(),
                response.request(), response, null);
    }

    /**
     * Maps a sitemap entry.
     *
     * <p>Sitemap entries carry no stable id of their own, so one is derived from the message
     * itself. That keeps ids reproducible across runs, which is what lets evidence recorded
     * in a saved sidecar still resolve after a restart.
     */
    public static HttpExchange fromSiteMap(HttpRequestResponse entry) {
        HttpRequest request = entry.request();
        HttpResponse response = entry.hasResponse() ? entry.response() : null;
        String id = "site-" + Ids.of(request.method(), request.url(),
                response == null ? "" : String.valueOf(response.statusCode()));
        return build(id, Source.SITEMAP, Instant.EPOCH, request, response, null);
    }

    private static HttpExchange build(String id, Source source, Instant time,
                                      HttpRequest request, HttpResponse response, String burpRef) {
        var service = request.httpService();
        String path = request.pathWithoutQuery();
        String query = request.query() == null ? "" : request.query();

        List<Header> requestHeaders = headers(request.headers());
        List<Header> responseHeaders = response == null ? List.of() : headers(response.headers());

        // isInScope() can throw when the request has no service attached, which happens for
        // hand-crafted entries. Out of scope is the safe answer: it only ever suppresses work.
        boolean inScope;
        try {
            inScope = request.isInScope();
        } catch (RuntimeException e) {
            inScope = false;
        }

        return new HttpExchange(
                id, source, time, inScope,
                request.method(), service.host(), service.port(), service.secure(),
                path, query,
                requestHeaders,
                head(request.body()),
                contentType(requestHeaders),
                response == null ? 0 : response.statusCode(),
                responseHeaders,
                head(response == null ? null : response.body()),
                contentType(responseHeaders),
                0L,
                response == null || response.body() == null ? 0 : response.body().length(),
                burpRef);
    }

    private static List<Header> headers(List<HttpHeader> source) {
        List<Header> out = new ArrayList<>(source.size());
        for (HttpHeader h : source) {
            out.add(new Header(h.name(), h.value()));
        }
        return out;
    }

    private static String contentType(List<Header> headers) {
        for (Header h : headers) {
            if (h.is("Content-Type")) {
                return h.value();
            }
        }
        return "";
    }

    /**
     * Decodes the head of a body as ISO-8859-1.
     *
     * <p>That charset is chosen for a specific property, not as a guess at the real encoding:
     * it maps every byte to exactly one character, so it never fails, never substitutes, and
     * leaves string offsets identical to byte offsets. Evidence markers recorded against the
     * decoded text therefore highlight the right bytes when Burp renders the raw message,
     * which UTF-8 decoding would silently break on any non-ASCII body.
     */
    private static String head(burp.api.montoya.core.ByteArray body) {
        if (body == null || body.length() == 0) {
            return "";
        }
        // Slice before copying. getBytes() on a multi-megabyte download would copy all of it
        // only for everything past the first 64 KB to be thrown away, once per history entry.
        int length = Math.min(body.length(), HttpExchange.BODY_HEAD_LIMIT);
        byte[] head = length == body.length() ? body.getBytes() : body.subArray(0, length).getBytes();
        return new String(head, StandardCharsets.ISO_8859_1);
    }
}
