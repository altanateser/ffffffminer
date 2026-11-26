package com.ffffff.spidey.model;

import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;

/**
 * Many observed requests collapsed into the one endpoint they actually represent.
 *
 * <p>This is the unit everything downstream works on, and the reason spidEy scales.
 * A history of fifty thousand requests is typically two to eight hundred templates - a
 * reduction of one to two orders of magnitude - because {@code /user/1}, {@code /user/2}
 * and {@code /user/9913} are one endpoint, not three. Detection runs once per template
 * instead of once per request, the LLM is fed templates rather than traffic, and the
 * checklist has one row per endpoint instead of one per hit.
 *
 * <p>Parameter <em>names</em> are retained and parameter <em>values</em> are discarded.
 * Names are the signal - {@code is_admin} and {@code redirect_uri} are the finding - while
 * values are mostly session-specific noise that tokenises at base64 prices.
 */
public record EndpointTemplate(
        String key,
        String method,
        String host,
        int port,
        boolean tls,
        String templatePath,
        Set<String> queryParams,
        Set<String> bodyParams,
        Set<String> jsonPaths,
        Set<String> requestContentTypes,
        Set<String> responseContentTypes,
        Set<Integer> statuses,
        int hitCount,
        boolean authenticated,
        boolean stateChanging,
        boolean isStatic,
        List<String> exampleExchangeIds) {

    public EndpointTemplate {
        method = method == null ? "GET" : method.toUpperCase(Locale.ROOT);
        host = host == null ? "" : host;
        templatePath = templatePath == null || templatePath.isEmpty() ? "/" : templatePath;
        queryParams = sorted(queryParams);
        bodyParams = sorted(bodyParams);
        jsonPaths = sorted(jsonPaths);
        requestContentTypes = sorted(requestContentTypes);
        responseContentTypes = sorted(responseContentTypes);
        statuses = statuses == null ? Set.of() : Set.copyOf(new TreeSet<>(statuses));
        exampleExchangeIds = exampleExchangeIds == null ? List.of() : List.copyOf(exampleExchangeIds);
    }

    private static Set<String> sorted(Set<String> in) {
        return in == null ? Set.of() : Set.copyOf(new TreeSet<>(in));
    }

    /**
     * The identity of an endpoint: method, authority and templated path.
     *
     * <p>Parameter names are deliberately <em>not</em> part of the key. They are aggregated
     * into the template instead. Including them would fragment one endpoint into several
     * ({@code /orders?page=1} and {@code /orders?page=1&sort=date} are the same endpoint),
     * and worse, discovering one new optional parameter on a retest would change the key
     * and orphan every note the tester had written against it.
     */
    public static String keyFor(String method, String host, int port, String templatePath) {
        return Ids.of(method.toUpperCase(Locale.ROOT), host, String.valueOf(port), templatePath);
    }

    /** Every parameter name seen on this endpoint, from any insertion point. */
    public Set<String> allParams() {
        Set<String> all = new TreeSet<>(queryParams);
        all.addAll(bodyParams);
        all.addAll(jsonPaths);
        return all;
    }

    /** True when a request to this endpoint was ever refused for authz reasons. */
    public boolean sawAuthzBoundary() {
        return statuses.contains(401) || statuses.contains(403);
    }

    public boolean sawSuccess() {
        return statuses.stream().anyMatch(s -> s >= 200 && s < 300);
    }

    /** Placeholder segments, which are exactly the object references worth swapping. */
    public List<String> placeholders() {
        return List.of(templatePath.split("/")).stream()
                .filter(s -> s.startsWith("{") && s.endsWith("}"))
                .toList();
    }

    public boolean hasPlaceholder() {
        return templatePath.indexOf('{') >= 0;
    }

    public String origin() {
        boolean defaultPort = (tls && port == 443) || (!tls && port == 80);
        return (tls ? "https://" : "http://") + host + (defaultPort ? "" : ":" + port);
    }

    /** Compact display form, and the exact form fed to the LLM. */
    public String label() {
        return method + " " + templatePath;
    }

    @Override
    public String toString() {
        return label();
    }
}
