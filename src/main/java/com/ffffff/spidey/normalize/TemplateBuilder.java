package com.ffffff.spidey.normalize;

import com.ffffff.spidey.model.EndpointTemplate;
import com.ffffff.spidey.model.HttpExchange;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Collapses a corpus of exchanges into the endpoints they represent.
 *
 * <p>Shape classification alone gets most of the way, but it cannot see that
 * {@code /product/red-shoes} and {@code /product/blue-hat} are one route - both segments
 * are ordinary words. The fix is the <b>cardinality rule</b>: a position whose value varies
 * across many sibling requests is a variable, whatever it looks like. That is also exactly
 * the signal that says "the caller chose this value", which is the definition of an object
 * reference and therefore of an IDOR candidate.
 *
 * <p>Cardinality is applied left to right, one position at a time, because collapsing
 * position <i>n</i> changes which requests are siblings at position <i>n+1</i>. Bucketing
 * every position against the original literal prefixes in a single pass would scatter deep
 * segments across hundreds of near-empty buckets, and none would ever reach the threshold.
 */
public final class TemplateBuilder {

    /**
     * How many distinct values a position needs before it is treated as a variable.
     *
     * <p>Deliberately conservative. The shape tests in {@link PathNormalizer} already catch
     * the overwhelming majority of real object references - numeric ids, UUIDs, hashes,
     * tokens - without any corpus knowledge. Cardinality only has to cover slug-style APIs,
     * so it can afford to wait for strong evidence.
     *
     * <p>The failure modes are not symmetric. A missed collapse costs a few duplicate
     * checklist rows for the same test, which is untidy. A wrong collapse merges genuinely
     * different pages - {@code /admin}, {@code /settings}, {@code /billing} become
     * {@code /{slug}} - and the tester simply stops seeing {@code /admin}. The second is far
     * worse, so the threshold sits well above the size of a typical closed route vocabulary.
     */
    public static final int MIN_DISTINCT = 8;

    private TemplateBuilder() {
    }

    /** Collapses exchanges into templates, ordered by descending hit count. */
    public static List<EndpointTemplate> build(List<HttpExchange> exchanges) {
        List<Row> rows = new ArrayList<>(exchanges.size());
        int maxDepth = 0;
        for (HttpExchange e : exchanges) {
            Row row = new Row(e);
            rows.add(row);
            maxDepth = Math.max(maxDepth, row.segments.length);
        }
        for (int position = 0; position < maxDepth; position++) {
            applyCardinality(rows, position);
        }
        return group(rows);
    }

    /**
     * Decides, for one path position, which literal values are really variables.
     *
     * <p>Buckets by host plus the already-templated prefix, so {@code /api/v1/{id}} and
     * {@code /admin/{id}} are counted separately - a segment is only a variable relative to
     * the route that reaches it.
     *
     * <p>Two guards keep this from eating real routes:
     *
     * <ul>
     *   <li><b>Never at position zero.</b> A variable segment sits under a collection
     *       ({@code /product/}, {@code /users/}, {@code /t/}); the root is where a site puts
     *       its pages. Without this, a site with {@code /about}, {@code /contact},
     *       {@code /pricing}, {@code /careers} and {@code /blog} collapses to {@code /{slug}}
     *       and the tester loses every one of them. It also makes locale prefixes safe by
     *       construction rather than by hoping the count stays low.
     *   <li><b>Never a version vocabulary.</b> {@code /api/v1/}, {@code /api/v2/} are the
     *       API-versioning surface spidEy is specifically meant to report on. Collapsing
     *       them to {@code /api/{slug}/} would destroy the one signal that finds a forgotten
     *       old version still serving traffic.
     * </ul>
     */
    private static void applyCardinality(List<Row> rows, int position) {
        if (position == 0) {
            return;
        }
        Map<String, Bucket> buckets = new HashMap<>();
        for (Row row : rows) {
            if (position >= row.segments.length || row.shapes[position] != SegmentShape.LITERAL) {
                continue;
            }
            buckets.computeIfAbsent(row.bucketKey(position), k -> new Bucket())
                    .add(row.segments[position]);
        }

        Set<String> variable = new HashSet<>();
        for (Map.Entry<String, Bucket> e : buckets.entrySet()) {
            Bucket b = e.getValue();
            if (b.distinct.size() > MIN_DISTINCT && !allVersionLike(b.distinct)) {
                variable.add(e.getKey());
            }
        }

        for (Row row : rows) {
            if (position >= row.segments.length || row.shapes[position] != SegmentShape.LITERAL) {
                continue;
            }
            if (variable.contains(row.bucketKey(position))) {
                row.shapes[position] = SegmentShape.SLUG;
            }
        }
    }

    /** True when every value looks like {@code v1}, {@code v2.1}, {@code V3}. */
    static boolean allVersionLike(Set<String> values) {
        for (String v : values) {
            if (v.length() < 2 || (v.charAt(0) != 'v' && v.charAt(0) != 'V')) {
                return false;
            }
            boolean sawDigit = false;
            for (int i = 1; i < v.length(); i++) {
                char c = v.charAt(i);
                if (c >= '0' && c <= '9') {
                    sawDigit = true;
                } else if (c != '.') {
                    return false;
                }
            }
            if (!sawDigit) {
                return false;
            }
        }
        return true;
    }

    /** Groups templated rows and folds their observations together. */
    private static List<EndpointTemplate> group(List<Row> rows) {
        Map<String, Agg> byKey = new LinkedHashMap<>();
        for (Row row : rows) {
            HttpExchange e = row.exchange;
            String templatePath = row.templatePath();
            String key = EndpointTemplate.keyFor(e.method(), e.host(), e.port(), templatePath);
            byKey.computeIfAbsent(key, k -> new Agg(k, e, templatePath)).add(e);
        }
        return byKey.values().stream()
                .map(Agg::toTemplate)
                .sorted((a, b) -> Integer.compare(b.hitCount(), a.hitCount()))
                .toList();
    }

    // ------------------------------------------------------------------ internals

    /** One exchange plus its per-segment classification, mutated as cardinality is applied. */
    private static final class Row {
        final HttpExchange exchange;
        final String[] segments;
        final SegmentShape[] shapes;

        Row(HttpExchange exchange) {
            this.exchange = exchange;
            this.segments = PathNormalizer.segments(exchange.path());
            this.shapes = new SegmentShape[segments.length];
            for (int i = 0; i < segments.length; i++) {
                shapes[i] = PathNormalizer.classify(segments[i]);
            }
        }

        String bucketKey(int position) {
            return exchange.host() + " " + prefix(position);
        }

        /** The templated path up to, but excluding, {@code position}. */
        String prefix(int position) {
            StringBuilder out = new StringBuilder(32);
            for (int i = 0; i < position && i < segments.length; i++) {
                out.append('/').append(render(i));
            }
            return out.toString();
        }

        String templatePath() {
            if (segments.length == 0) {
                return "/";
            }
            StringBuilder out = new StringBuilder(48);
            for (int i = 0; i < segments.length; i++) {
                out.append('/').append(render(i));
            }
            return out.toString();
        }

        private String render(int i) {
            String placeholder = shapes[i].placeholder();
            return placeholder == null ? segments[i] : placeholder;
        }
    }

    private static final class Bucket {
        final Set<String> distinct = new HashSet<>();
        int hits;

        void add(String value) {
            distinct.add(value);
            hits++;
        }
    }

    /** Accumulates every observation of one endpoint. */
    private static final class Agg {
        private final String key;
        private final String method;
        private final String host;
        private final int port;
        private final boolean tls;
        private final String templatePath;
        private final boolean isStatic;
        private final Set<String> queryParams = new TreeSet<>();
        private final Set<String> bodyParams = new TreeSet<>();
        private final Set<String> jsonPaths = new TreeSet<>();
        private final Set<String> reqTypes = new TreeSet<>();
        private final Set<String> respTypes = new TreeSet<>();
        private final Set<Integer> statuses = new TreeSet<>();
        private final List<String> examples = new ArrayList<>();
        private int hits;
        private boolean authenticated;
        private boolean stateChanging;

        Agg(String key, HttpExchange first, String templatePath) {
            this.key = key;
            this.method = first.method();
            this.host = first.host();
            this.port = first.port();
            this.tls = first.tls();
            this.templatePath = templatePath;
            this.isStatic = PathNormalizer.isStaticPath(first.path());
        }

        void add(HttpExchange e) {
            hits++;
            queryParams.addAll(ParamExtractor.queryParams(e.query()));
            bodyParams.addAll(ParamExtractor.bodyParams(e));
            jsonPaths.addAll(ParamExtractor.jsonPaths(e));
            if (!e.requestContentType().isEmpty()) {
                reqTypes.add(baseType(e.requestContentType()));
            }
            if (!e.responseContentType().isEmpty()) {
                respTypes.add(baseType(e.responseContentType()));
            }
            if (e.hasResponse()) {
                statuses.add(e.status());
            }
            authenticated |= e.authenticated();
            stateChanging |= e.stateChanging();
            // A handful of exemplars is all the UI and the LLM ever need; keeping every id
            // for a heavily-hit endpoint would put the history back inside the template.
            if (examples.size() < 5) {
                examples.add(e.id());
            }
        }

        private static String baseType(String contentType) {
            int semi = contentType.indexOf(';');
            return (semi < 0 ? contentType : contentType.substring(0, semi)).trim();
        }

        EndpointTemplate toTemplate() {
            return new EndpointTemplate(key, method, host, port, tls, templatePath,
                    queryParams, bodyParams, jsonPaths, reqTypes, respTypes, statuses,
                    hits, authenticated, stateChanging, isStatic, examples);
        }
    }
}
