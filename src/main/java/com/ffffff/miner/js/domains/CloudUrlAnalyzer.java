package com.ffffff.miner.js.domains;

import com.ffffff.miner.core.ContentClassifier;
import com.ffffff.miner.core.Evidence;
import com.ffffff.miner.core.FindingType;
import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.js.AnalysisContext;
import com.ffffff.miner.js.Analyzer;
import com.ffffff.miner.js.JsSettings;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Finds cloud storage and platform URLs referenced by a site.
 *
 * <p>Upstream's pattern was one long hand-written alternation with <b>unescaped dots</b>,
 * so {@code s3.amazonaws.com} also matched {@code s3Xamazonaws0com}. Rather than escape
 * the existing literal - which rots the moment anyone adds a provider - the alternation
 * is generated from a list of suffixes at class-init using {@link java.util.regex.Pattern#quote},
 * so an unescaped dot is structurally impossible.
 *
 * <p>The provider list is also considerably longer: upstream's 19 entries predate most of
 * the platforms a modern application actually uses.
 */
public final class CloudUrlAnalyzer implements Analyzer {

    /** Host suffixes that identify a managed service. Order is display order. */
    static final Map<String, String> PROVIDERS = buildProviders();

    private static Map<String, String> buildProviders() {
        Map<String, String> providers = new LinkedHashMap<>();

        // AWS
        for (String suffix : new String[]{
                "s3.amazonaws.com", "s3-accelerate.amazonaws.com", "rds.amazonaws.com",
                "cache.amazonaws.com", "elb.amazonaws.com", "execute-api.amazonaws.com",
                "lambda-url.on.aws", "amazonaws.com.cn", "cloudfront.net", "awsapps.com"}) {
            providers.put(suffix, "AWS");
        }
        // Azure
        for (String suffix : new String[]{
                "blob.core.windows.net", "file.core.windows.net", "queue.core.windows.net",
                "table.core.windows.net", "dfs.core.windows.net", "database.windows.net",
                "azurewebsites.net", "azureedge.net", "azurecr.io", "vault.azure.net",
                "servicebus.windows.net", "onedrive.live.com", "1drv.com"}) {
            providers.put(suffix, "Azure");
        }
        // Google Cloud
        for (String suffix : new String[]{
                "storage.googleapis.com", "storage.cloud.google.com",
                "storage-download.googleapis.com", "firebaseio.com", "firebasestorage.app",
                "firebasestorage.googleapis.com", "appspot.com", "run.app",
                "cloudfunctions.net", "web.app"}) {
            providers.put(suffix, "Google Cloud");
        }
        // Other object storage
        providers.put("digitaloceanspaces.com", "DigitalOcean");
        providers.put("oraclecloud.com", "Oracle Cloud");
        providers.put("aliyuncs.com", "Alibaba Cloud");
        providers.put("rackcdn.com", "Rackspace");
        providers.put("objects.cdn.dream.io", "DreamHost");
        providers.put("objects-us-west-1.dream.io", "DreamHost");
        providers.put("wasabisys.com", "Wasabi");
        providers.put("backblazeb2.com", "Backblaze B2");
        providers.put("linodeobjects.com", "Linode");
        providers.put("r2.cloudflarestorage.com", "Cloudflare R2");
        providers.put("cos.ap-guangzhou.myqcloud.com", "Tencent COS");
        providers.put("myqcloud.com", "Tencent Cloud");
        providers.put("obs.cn-north-4.myhuaweicloud.com", "Huawei OBS");
        // Platforms
        providers.put("supabase.co", "Supabase");
        providers.put("vercel.app", "Vercel");
        providers.put("netlify.app", "Netlify");
        providers.put("workers.dev", "Cloudflare Workers");
        providers.put("pages.dev", "Cloudflare Pages");
        providers.put("herokuapp.com", "Heroku");
        providers.put("fly.dev", "Fly.io");
        providers.put("render.com", "Render");
        providers.put("railway.app", "Railway");
        return providers;
    }

    private final PatternSet patterns;
    private final JsSettings settings;

    public CloudUrlAnalyzer(RegexEngine engine, JsSettings settings) {
        this.settings = settings;

        StringBuilder alternation = new StringBuilder();
        for (String suffix : PROVIDERS.keySet()) {
            if (alternation.length() > 0) {
                alternation.append('|');
            }
            // Quoting is what makes an unescaped dot impossible by construction.
            alternation.append(java.util.regex.Pattern.quote(suffix));
        }

        // RE2 has no lookbehind, so the host boundary is expressed as a capture group
        // starting at a real label rather than as an assertion.
        String regex = "((?:[A-Za-z0-9_\\-]{1,63}\\.){0,10}(?:" + alternation + "))"
                + "(/[A-Za-z0-9_\\-./%?=&+~]{0,200})?";

        this.patterns = PatternSet.builder(engine)
                .maxMatchesPerPattern(2_000)
                .add("cloud", regex, RegexEngine.CASE_INSENSITIVE, 1,
                        PROVIDERS.keySet().toArray(new String[0]))
                .build();
    }

    @Override
    public String id() {
        return "js.cloud-urls";
    }

    @Override
    public String displayName() {
        return "Cloud resources";
    }

    @Override
    public ContentClassifier.Kind[] accepts() {
        return new ContentClassifier.Kind[]{
                ContentClassifier.Kind.JAVASCRIPT,
                ContentClassifier.Kind.JSON,
                ContentClassifier.Kind.HTML,
                ContentClassifier.Kind.SOURCE_MAP,
                ContentClassifier.Kind.CSS};
    }

    @Override
    public void analyze(AnalysisContext context) {
        if (context.body().isEmpty()) {
            return;
        }
        PatternSet.Result result = patterns.scan(context.body());
        context.cancellation().check();
        if (result.matches().isEmpty()) {
            return;
        }

        int max = context.settings().integer(settings.maxEndpoints);
        Set<String> seen = new LinkedHashSet<>();
        List<Evidence> evidence = new ArrayList<>();

        for (PatternSet.PatternMatch match : result.matches()) {
            if (evidence.size() >= max) {
                break;
            }
            String host = match.value().toLowerCase(Locale.ROOT);
            if (!seen.add(host)) {
                continue;
            }
            evidence.add(new Evidence(host, providerFor(host),
                    List.of(match.range()), List.of()));
        }
        if (evidence.isEmpty()) {
            return;
        }

        context.report(context.draft(FindingType.CLOUD_URLS)
                .detail(evidence.size() + " managed-service host(s) referenced by "
                        + context.url() + ".\n\nWorth checking each for public read or write "
                        + "access, and for whether the bucket or project name reveals internal "
                        + "naming.")
                .attribute("count", Integer.toString(evidence.size()))
                .evidence(evidence)
                .build());
    }

    /** Longest matching suffix wins, so a regional host is attributed correctly. */
    static String providerFor(String host) {
        String best = "";
        String provider = "cloud service";
        for (Map.Entry<String, String> entry : PROVIDERS.entrySet()) {
            String suffix = entry.getKey();
            if ((host.equals(suffix) || host.endsWith("." + suffix)) && suffix.length() > best.length()) {
                best = suffix;
                provider = entry.getValue();
            }
        }
        return provider;
    }
}
