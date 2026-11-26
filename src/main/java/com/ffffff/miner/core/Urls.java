package com.ffffff.miner.core;

import java.net.URI;
import java.util.Locale;

/** Small URL helpers shared by the dedup key, the passive gate, and the exporters. */
public final class Urls {

    private Urls() {
    }

    /** Strips the query string and fragment, leaving scheme, authority and path. */
    public static String withoutQuery(String url) {
        if (url == null) {
            return "";
        }
        int cut = url.length();
        int q = url.indexOf('?');
        if (q >= 0) {
            cut = q;
        }
        int h = url.indexOf('#');
        if (h >= 0 && h < cut) {
            cut = h;
        }
        return url.substring(0, cut);
    }

    /**
     * The path component, without query. Returns {@code "/"} when there is none.
     *
     * <p>Used by content classification: upstream js-miner tested
     * {@code url.getPath().endsWith(".js")} against a value that could still carry a
     * query, so {@code /app.js?v=3} was silently skipped.
     */
    public static String path(String url) {
        try {
            String path = URI.create(url).getPath();
            return (path == null || path.isEmpty()) ? "/" : path;
        } catch (RuntimeException e) {
            String stripped = withoutQuery(url);
            int schemeEnd = stripped.indexOf("://");
            int from = (schemeEnd < 0) ? 0 : schemeEnd + 3;
            int slash = stripped.indexOf('/', from);
            return (slash < 0) ? "/" : stripped.substring(slash);
        }
    }

    /** Lowercased filename extension without the dot, or empty if there is none. */
    public static String extension(String url) {
        String path = path(url);
        int slash = path.lastIndexOf('/');
        String name = (slash < 0) ? path : path.substring(slash + 1);
        int dot = name.lastIndexOf('.');
        return (dot < 0 || dot == name.length() - 1)
                ? ""
                : name.substring(dot + 1).toLowerCase(Locale.ROOT);
    }

    /** {@code host} or {@code host:port} when the port is not the scheme default. */
    public static String authority(String host, int port, boolean secure) {
        boolean defaultPort = (secure && port == 443) || (!secure && port == 80);
        return defaultPort ? host : host + ":" + port;
    }
}
