package com.ffffff.spidey.testing;

import com.ffffff.spidey.model.Header;
import com.ffffff.spidey.model.HttpExchange;
import com.ffffff.spidey.model.Source;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Terse construction of {@link HttpExchange} values for tests.
 *
 * <p>The detection engine is deliberately free of Montoya, and this is what cashes that in:
 * a rule can be exercised against a hundred synthetic requests in a millisecond, with no
 * Burp running and no jar to reload.
 */
public final class Fixtures {

    private static final AtomicInteger SEQ = new AtomicInteger();

    private Fixtures() {
    }

    public static Builder get(String path) {
        return new Builder("GET", path);
    }

    public static Builder post(String path) {
        return new Builder("POST", path);
    }

    public static Builder request(String method, String path) {
        return new Builder(method, path);
    }

    /** Many GETs against one path pattern, for exercising the cardinality rule. */
    public static List<HttpExchange> many(String pathTemplate, String... values) {
        List<HttpExchange> out = new ArrayList<>();
        for (String v : values) {
            out.add(get(pathTemplate.replace("*", v)).build());
        }
        return out;
    }

    public static final class Builder {
        private final String method;
        private String path;
        private String query = "";
        private String host = "example.com";
        private int port = 443;
        private boolean tls = true;
        private int status = 200;
        private String requestContentType = "";
        private String requestBody = "";
        private String responseContentType = "text/html";
        private String responseBody = "";
        private final List<Header> requestHeaders = new ArrayList<>();
        private final List<Header> responseHeaders = new ArrayList<>();

        private Builder(String method, String path) {
            this.method = method;
            int q = path.indexOf('?');
            if (q >= 0) {
                this.path = path.substring(0, q);
                this.query = path.substring(q + 1);
            } else {
                this.path = path;
            }
        }

        public Builder host(String h) {
            this.host = h;
            return this;
        }

        /** Points the exchange at a real local server, for runner tests over sockets. */
        public Builder at(String host, int port, boolean tls) {
            this.host = host;
            this.port = port;
            this.tls = tls;
            return this;
        }

        public Builder status(int s) {
            this.status = s;
            return this;
        }

        public Builder json(String body) {
            this.requestContentType = "application/json";
            this.requestBody = body;
            return this;
        }

        public Builder form(String body) {
            this.requestContentType = "application/x-www-form-urlencoded";
            this.requestBody = body;
            return this;
        }

        public Builder multipart(String body) {
            this.requestContentType = "multipart/form-data; boundary=X";
            this.requestBody = body;
            return this;
        }

        public Builder reqHeader(String name, String value) {
            this.requestHeaders.add(new Header(name, value));
            return this;
        }

        public Builder respHeader(String name, String value) {
            this.responseHeaders.add(new Header(name, value));
            return this;
        }

        public Builder responseType(String contentType) {
            this.responseContentType = contentType;
            return this;
        }

        public Builder responseBody(String body) {
            this.responseBody = body;
            return this;
        }

        public Builder authenticated() {
            return reqHeader("Authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig");
        }

        public HttpExchange build() {
            return new HttpExchange(
                    "fx-" + SEQ.incrementAndGet(), Source.PROXY, Instant.EPOCH, true,
                    method, host, port, tls, path, query,
                    requestHeaders, requestBody, requestContentType,
                    status, responseHeaders, responseBody, responseContentType,
                    12L, responseBody.length(), null);
        }
    }
}
