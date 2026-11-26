package com.ffffff.miner.js.secrets;

import com.ffffff.miner.core.PatternSet;
import com.ffffff.miner.core.RegexEngine;
import com.ffffff.miner.core.Severity;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static com.ffffff.miner.js.secrets.SecretPattern.heuristic;
import static com.ffffff.miner.js.secrets.SecretPattern.structural;

/**
 * The secret-detection rule set.
 *
 * <p>Upstream js-miner had exactly one rule: a keyword such as {@code token} or
 * {@code password} adjacent to a quoted value, filtered by Shannon entropy. That is a
 * 2019 approach - it produces a lot of noise, and it misses any credential that is not
 * sitting next to a helpful variable name, which in minified code is most of them.
 *
 * <p>Most rules here instead match a provider's own credential format. Those are close to
 * zero-false-positive because the prefix carries the meaning, and because they all
 * declare mandatory literals they cost essentially nothing until one actually appears.
 * The keyword rule is kept as a clearly-labelled lower-confidence tier.
 */
public final class SecretCatalog {

    private SecretCatalog() {
    }

    /** Every rule, in report order. */
    public static List<SecretPattern> patterns() {
        return PATTERNS;
    }

    public static Map<String, SecretPattern> byId() {
        Map<String, SecretPattern> map = new LinkedHashMap<>();
        for (SecretPattern p : PATTERNS) {
            map.put(p.id(), p);
        }
        return map;
    }

    /** Compiles the catalogue into a prefiltered, scannable set. */
    public static PatternSet compile(RegexEngine engine, boolean includeHeuristics) {
        PatternSet.Builder builder = PatternSet.builder(engine).maxMatchesPerPattern(200);
        for (SecretPattern p : PATTERNS) {
            if (!includeHeuristics && !p.isStructural()) {
                continue;
            }
            builder.add(p.id(), p.regex(), p.flags(), p.valueGroup(),
                    p.literals().toArray(new String[0]));
        }
        return builder.build();
    }

    private static final List<SecretPattern> PATTERNS = List.of(

            // ---- AWS ---------------------------------------------------------
            structural("aws.access-key", "AWS access key ID",
                    "\\b(AKIA[0-9A-Z]{16})\\b", 1, Severity.HIGH, "aws", "AKIA"),
            structural("aws.temp-key", "AWS temporary access key ID",
                    "\\b(ASIA[0-9A-Z]{16})\\b", 1, Severity.HIGH, "aws", "ASIA"),
            // The secret key itself has no distinctive shape, so it is only reported when
            // it sits next to an AWS-ish name. Without that anchor this would match every
            // 40-character base64 blob in a bundle.
            heuristic("aws.secret-key", "AWS secret access key",
                    "(?i)aws[a-z0-9_.\\-]{0,20}(secret|private)[a-z0-9_.\\-]{0,20}"
                            + "[\"'\\s:=]{1,10}([A-Za-z0-9/+=]{40})",
                    RegexEngine.CASE_INSENSITIVE, 2, "aws"),

            // ---- GitHub ------------------------------------------------------
            structural("github.pat", "GitHub personal access token",
                    "\\b(ghp_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "github", "ghp_"),
            structural("github.oauth", "GitHub OAuth token",
                    "\\b(gho_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "github", "gho_"),
            structural("github.user-server", "GitHub user-to-server token",
                    "\\b(ghu_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "github", "ghu_"),
            structural("github.server", "GitHub server-to-server token",
                    "\\b(ghs_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "github", "ghs_"),
            structural("github.refresh", "GitHub refresh token",
                    "\\b(ghr_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "github", "ghr_"),
            structural("github.fine-grained", "GitHub fine-grained PAT",
                    "\\b(github_pat_[A-Za-z0-9_]{60,90})\\b", 1, Severity.HIGH, "github",
                    "github_pat_"),

            // ---- GitLab ------------------------------------------------------
            structural("gitlab.pat", "GitLab personal access token",
                    "\\b(glpat-[A-Za-z0-9_\\-]{20,})", 1, Severity.HIGH, "", "glpat-"),

            // ---- Slack -------------------------------------------------------
            structural("slack.token", "Slack token",
                    "\\b(xox[baprs]-[0-9A-Za-z\\-]{10,72})", 1, Severity.HIGH, "slack",
                    "xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-"),
            structural("slack.app-token", "Slack app-level token",
                    "\\b(xapp-[0-9]-[A-Za-z0-9\\-]{10,})", 1, Severity.HIGH, "", "xapp-"),
            structural("slack.webhook", "Slack incoming webhook",
                    "(https://hooks\\.slack\\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)",
                    1, Severity.MEDIUM, "", "hooks.slack.com"),

            // ---- Stripe ------------------------------------------------------
            structural("stripe.secret", "Stripe live secret key",
                    "\\b(sk_live_[0-9A-Za-z]{20,})", 1, Severity.HIGH, "", "sk_live_"),
            structural("stripe.restricted", "Stripe live restricted key",
                    "\\b(rk_live_[0-9A-Za-z]{20,})", 1, Severity.HIGH, "", "rk_live_"),

            // ---- AI providers ------------------------------------------------
            structural("openai.project", "OpenAI project key",
                    "\\b(sk-proj-[A-Za-z0-9_\\-]{20,})", 1, Severity.HIGH, "", "sk-proj-"),
            structural("anthropic.key", "Anthropic API key",
                    "\\b(sk-ant-[A-Za-z0-9_\\-]{20,})", 1, Severity.HIGH, "", "sk-ant-"),
            structural("huggingface.token", "Hugging Face token",
                    "\\b(hf_[A-Za-z0-9]{34})\\b", 1, Severity.HIGH, "", "hf_"),

            // ---- Google ------------------------------------------------------
            structural("google.api-key", "Google API key",
                    "\\b(AIza[0-9A-Za-z_\\-]{35})\\b", 1, Severity.MEDIUM, "", "AIza"),
            structural("google.oauth", "Google OAuth access token",
                    "\\b(ya29\\.[0-9A-Za-z_\\-]{20,})", 1, Severity.HIGH, "", "ya29."),
            structural("google.service-account", "Google service account key",
                    "(\"type\"\\s*:\\s*\"service_account\")", 1, Severity.HIGH, "",
                    "service_account"),

            // ---- Package registries -------------------------------------------
            structural("npm.token", "npm access token",
                    "\\b(npm_[A-Za-z0-9]{36})\\b", 1, Severity.HIGH, "", "npm_"),
            structural("pypi.token", "PyPI upload token",
                    "\\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\\-]{50,})", 1, Severity.HIGH, "",
                    "pypi-AgEIcHlwaS5vcmc"),
            structural("docker.pat", "Docker Hub personal access token",
                    "\\b(dckr_pat_[A-Za-z0-9_\\-]{20,})", 1, Severity.HIGH, "", "dckr_pat_"),

            // ---- Cloud / hosting ----------------------------------------------
            structural("digitalocean.token", "DigitalOcean token",
                    "\\b((?:dop|doo|dor)_v1_[a-f0-9]{64})\\b", 1, Severity.HIGH, "",
                    "dop_v1_", "doo_v1_", "dor_v1_"),
            structural("supabase.service-key", "Supabase service key",
                    "\\b(sbp_[a-f0-9]{40})\\b", 1, Severity.HIGH, "", "sbp_"),
            structural("atlassian.token", "Atlassian API token",
                    "\\b(ATATT3[A-Za-z0-9_\\-=]{20,})", 1, Severity.HIGH, "", "ATATT3"),
            structural("newrelic.key", "New Relic API key",
                    "\\b(NRAK-[A-Z0-9]{27})\\b", 1, Severity.HIGH, "", "NRAK-"),
            structural("postman.key", "Postman API key",
                    "\\b(PMAK-[a-f0-9]{24}-[a-f0-9]{34})\\b", 1, Severity.HIGH, "", "PMAK-"),
            structural("linear.key", "Linear API key",
                    "\\b(lin_api_[A-Za-z0-9]{40})\\b", 1, Severity.HIGH, "", "lin_api_"),

            // ---- Messaging / email ---------------------------------------------
            structural("sendgrid.key", "SendGrid API key",
                    "\\b(SG\\.[A-Za-z0-9_\\-]{22}\\.[A-Za-z0-9_\\-]{43})\\b", 1, Severity.HIGH,
                    "", "SG."),
            structural("mailgun.key", "Mailgun API key",
                    "\\b(key-[0-9a-f]{32})\\b", 1, Severity.HIGH, "", "key-"),
            structural("mailchimp.key", "Mailchimp API key",
                    "\\b([0-9a-f]{32}-us[0-9]{1,2})\\b", 1, Severity.HIGH, "", "-us"),
            structural("telegram.bot", "Telegram bot token",
                    "\\b([0-9]{8,10}:AA[A-Za-z0-9_\\-]{33})\\b", 1, Severity.HIGH, "", ":AA"),
            structural("discord.webhook", "Discord webhook",
                    "(https://discord(?:app)?\\.com/api/webhooks/[0-9]+/[A-Za-z0-9_\\-]+)",
                    1, Severity.MEDIUM, "", "/api/webhooks/"),

            // ---- Commerce -------------------------------------------------------
            structural("square.access", "Square access token",
                    "\\b(sq0atp-[0-9A-Za-z_\\-]{22})\\b", 1, Severity.HIGH, "", "sq0atp-"),
            structural("square.oauth", "Square OAuth secret",
                    "\\b(sq0csp-[0-9A-Za-z_\\-]{43})\\b", 1, Severity.HIGH, "", "sq0csp-"),
            structural("shopify.token", "Shopify access token",
                    "\\b((?:shpat|shpss|shpca|shppa)_[a-fA-F0-9]{32})\\b", 1, Severity.HIGH, "",
                    "shpat_", "shpss_", "shpca_", "shppa_"),
            structural("braintree.token", "Braintree production token",
                    "(access_token\\$production\\$[0-9a-z]{16}\\$[0-9a-f]{32})", 1, Severity.HIGH,
                    "", "access_token$production$"),

            // ---- Context-anchored: distinctive only next to the vendor name -------
            heuristic("twilio.key", "Twilio credential",
                    "(?i)twilio[a-z0-9_.\\-]{0,25}[\"'\\s:=]{1,10}((?:SK|AC)[0-9a-fA-F]{32})",
                    RegexEngine.CASE_INSENSITIVE, 1, "twilio"),
            heuristic("algolia.key", "Algolia admin key",
                    "(?i)algolia[a-z0-9_.\\-]{0,25}[\"'\\s:=]{1,10}([a-f0-9]{32})",
                    RegexEngine.CASE_INSENSITIVE, 1, "algolia"),

            // ---- Generic but high-signal shapes -----------------------------------
            structural("crypto.private-key", "Private key",
                    "(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)", 1,
                    Severity.HIGH, "", "-----BEGIN"),
            structural("jwt", "JSON Web Token",
                    "\\b(eyJ[A-Za-z0-9_\\-]{8,}\\.eyJ[A-Za-z0-9_\\-]{8,}\\.[A-Za-z0-9_\\-]{8,})",
                    1, Severity.MEDIUM, "", "eyJ"),
            structural("sentry.dsn", "Sentry DSN with secret",
                    "(https://[0-9a-f]{32}:[0-9a-f]{32}@[A-Za-z0-9.\\-]+/[0-9]+)", 1,
                    Severity.MEDIUM, "", "sentry"),

            // ---- HTTP auth headers embedded in scripts -----------------------------
            heuristic("http.basic-auth", "HTTP Basic credentials",
                    "(?i)authorization[\"'\\s:=]{1,10}basic\\s+([A-Za-z0-9+/=]{12,})",
                    RegexEngine.CASE_INSENSITIVE, 1, "basic"),
            heuristic("http.bearer", "Hardcoded bearer token",
                    "(?i)authorization[\"'\\s:=]{1,10}bearer\\s+([A-Za-z0-9._\\-]{20,})",
                    RegexEngine.CASE_INSENSITIVE, 1, "bearer"),

            // ---- The upstream keyword rule, kept as an explicit low-confidence tier --
            // Every alternative in the keyword group is declared as a literal, so this
            // costs nothing on responses that contain none of them. Leaving them off
            // would make this single rule cost more than the whole rest of the catalogue.
            heuristic("generic.assignment", "Possible hardcoded credential",
                    "(?i)[\"'`]?[A-Za-z0-9_]{0,25}"
                            + "(secret|token|passwd|password|api[_-]?key|access[_-]?key|"
                            + "auth[_-]?key|private[_-]?key|client[_-]?secret|session[_-]?key)"
                            + "[A-Za-z0-9_]{0,25}[\"'`]?\\s*[:=]{1,2}\\s*"
                            + "[\"'`]([\\w\\-/~!@#$%^&*+.]{8,120})[\"'`]",
                    RegexEngine.CASE_INSENSITIVE, 2,
                    "secret", "token", "passwd", "password", "apikey", "api_key", "api-key",
                    "accesskey", "access_key", "access-key", "authkey", "auth_key", "auth-key",
                    "privatekey", "private_key", "private-key", "clientsecret", "client_secret",
                    "client-secret", "sessionkey", "session_key", "session-key")
    );
}
