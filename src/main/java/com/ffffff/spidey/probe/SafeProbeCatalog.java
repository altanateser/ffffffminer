package com.ffffff.spidey.probe;

import com.ffffff.spidey.model.EndpointTemplate;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Every request spidEy will ever send of its own accord, and nothing else.
 *
 * <p>An explicit catalogue rather than a rule, because "safe" is not a property that can be
 * inferred. Each entry below is a request a tester makes by hand in the first five minutes of
 * an engagement: it reads something, it changes nothing, and it carries no attacker-supplied
 * value. Adding to this list is a deliberate act that should be argued for in review.
 *
 * <p>Everything here is planned per host or per endpoint and deduplicated, so browsing a large
 * site does not turn into thousands of duplicate {@code /robots.txt} requests.
 */
public final class SafeProbeCatalog {

    /** An origin the target cannot own, used to see whether CORS reflects anything back. */
    public static final String PROBE_ORIGIN = "https://spidey-probe.invalid";

    /** Well-known paths worth one request per host. */
    private static final List<HostProbe> HOST_PROBES = List.of(
            new HostProbe("robots", "/robots.txt", "disallowed paths often name the interesting ones"),
            new HostProbe("sitemap", "/sitemap.xml", "enumerates content the crawl may have missed"),
            new HostProbe("security-txt", "/.well-known/security.txt", "disclosure policy and contacts"),
            new HostProbe("openapi-json", "/openapi.json", "full endpoint inventory if public"),
            new HostProbe("swagger-json", "/swagger.json", "full endpoint inventory if public"),
            new HostProbe("springdoc", "/v3/api-docs", "full endpoint inventory if public"),
            new HostProbe("git-head", "/.git/HEAD", "a readable .git is the whole source tree"),
            new HostProbe("dotenv", "/.env", "environment files carry credentials"),
            new HostProbe("actuator", "/actuator", "management endpoints range from harmless to a heap dump"));

    private record HostProbe(String id, String path, String reason) {
    }

    private SafeProbeCatalog() {
    }

    /**
     * Plans the probes for an analysis.
     *
     * <p>Returns a plan, not a result. Nothing is sent here; the caller shows this to the
     * tester, applies {@link ProbePolicy} to every entry, and only then hands it to a runner.
     */
    public static List<ProbeRequest> plan(List<EndpointTemplate> templates) {
        List<ProbeRequest> out = new ArrayList<>();
        Set<String> seenOrigins = new LinkedHashSet<>();
        Set<String> seen = new LinkedHashSet<>();

        for (EndpointTemplate template : templates) {
            String origin = template.origin();

            if (seenOrigins.add(origin)) {
                for (HostProbe probe : HOST_PROBES) {
                    add(out, seen, new ProbeRequest(probe.id(), template.key(), "GET",
                            origin, probe.path(), Map.of(), "", probe.reason()));
                }
            }

            if (template.isStatic()) {
                // The one thing worth asking about a static asset: is its source map published?
                if (template.templatePath().endsWith(".js")) {
                    add(out, seen, new ProbeRequest("sourcemap", template.key(), "GET", origin,
                            template.templatePath() + ".map", Map.of(), "",
                            "a published source map reconstructs the original source"));
                }
                continue;
            }

            // Endpoints the policy would refuse are skipped here too, so the dry-run preview
            // shows what will actually happen rather than a list half of which gets denied at
            // send time. The policy check still runs per request - this is convenience, not
            // the guarantee.
            if (ProbePolicy.destructiveWordIn(template.templatePath()) != null) {
                continue;
            }

            // What else does this route answer to? Reveals authorization attached to a handler
            // rather than to an object, without sending anything to any of those handlers.
            add(out, seen, new ProbeRequest("options", template.key(), "OPTIONS", origin,
                    concretePath(template), Map.of(), "",
                    "allowed methods reveal handlers the client never calls"));

            // Does the endpoint reflect an arbitrary Origin? One request, one header, no payload.
            add(out, seen, new ProbeRequest("cors-reflection", template.key(), "GET", origin,
                    concretePath(template), Map.of("Origin", PROBE_ORIGIN), "",
                    "an echoed Origin with credentials exposes authenticated responses"));

            if (isGraphQl(template)) {
                // Two questions, deliberately separate. __typename only proves the endpoint
                // speaks GraphQL - it answers even with introspection disabled - so on its own it
                // would be misread as "introspection enabled". The schema query answers that.
                add(out, seen, new ProbeRequest("graphql-introspection", template.key(), "POST",
                        origin, template.templatePath(),
                        Map.of("Content-Type", "application/json"),
                        "{\"query\":\"{__typename}\"}",
                        "confirms the endpoint speaks GraphQL"));
                add(out, seen, new ProbeRequest("graphql-schema", template.key(), "POST",
                        origin, template.templatePath(),
                        Map.of("Content-Type", "application/json"),
                        "{\"query\":\"{__schema{types{name}}}\"}",
                        "introspection turns every other GraphQL test into enumeration"));
            }
        }
        return out;
    }

    private static void add(List<ProbeRequest> out, Set<String> seen, ProbeRequest request) {
        // The body is part of the identity. Two GraphQL probes share method, URL and headers and
        // differ only in their query; keying without the body silently dropped the second one.
        if (seen.add(request.method() + " " + request.url() + " " + request.headers() + " " + request.body())) {
            out.add(request);
        }
    }

    private static boolean isGraphQl(EndpointTemplate template) {
        String path = template.templatePath().toLowerCase(java.util.Locale.ROOT);
        return path.endsWith("/graphql") || path.endsWith("/gql") || path.contains("/graphql/");
    }

    /**
     * Substitutes a placeholder back to a concrete value.
     *
     * <p>A template path cannot be requested - {@code /users/{id}} is not a URL. Placeholders
     * are filled with a deliberately implausible value so the probe cannot land on a real
     * object: the question being asked is "which methods does this route accept", and the
     * answer must not depend on somebody's actual record.
     */
    public static String concretePath(EndpointTemplate template) {
        String path = template.templatePath();
        path = path.replace("{id}", "0")
                .replace("{uuid}", "00000000-0000-4000-8000-000000000000")
                .replace("{oid}", "000000000000000000000000")
                .replace("{hash}", "0000000000000000000000000000000000000000")
                .replace("{token}", "spidey-probe-token")
                .replace("{date}", "1970-01-01")
                .replace("{slug}", "spidey-probe");
        return path;
    }

    /** The probes that would run, described for a dry-run preview. */
    public static String describe(List<ProbeRequest> plan) {
        StringBuilder out = new StringBuilder();
        out.append(plan.size()).append(" probe request(s):\n");
        for (ProbeRequest request : plan) {
            out.append("  ").append(request.summary());
            if (!request.headers().isEmpty()) {
                out.append("   ").append(request.headers());
            }
            out.append('\n');
        }
        return out.toString();
    }
}
