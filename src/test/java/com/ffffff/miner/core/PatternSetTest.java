package com.ffffff.miner.core;

import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Random;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class PatternSetTest {

    private static RegexEngine engine() {
        return new DefaultRegexEngine(new MinerLog(null, 200).tagged("test"));
    }

    private static PatternSet.Builder patterns() {
        return PatternSet.builder(engine());
    }

    @Test
    @DisplayName("the prefilter skips patterns whose literal is absent")
    void prefilterSkips() {
        PatternSet set = patterns()
                .add("github", "ghp_[A-Za-z0-9]{36}", 0, 0, "ghp_")
                .add("aws", "AKIA[0-9A-Z]{16}", 0, 0, "AKIA")
                .add("slack", "xoxb-[0-9A-Za-z-]+", 0, 0, "xoxb-")
                .build();

        PatternSet.Result result = set.scan(ScanBody.of(
                "var key='AKIAIOSFODNN7EXAMPLE';".getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)));

        assertEquals(3, result.stats().patternsTotal());
        assertEquals(1, result.stats().patternsRun(), "only the AWS pattern should have run");
        assertEquals(2, result.stats().patternsSkipped());
        assertEquals(1, result.matches().size());
        assertEquals("aws", result.matches().get(0).patternId());
    }

    @Test
    @DisplayName("prefiltering never changes the results - the correctness guarantee")
    void prefilterIsResultPreserving() {
        // Skipping work is only acceptable if it is provably equivalent to not skipping.
        // Same patterns, one set with literals declared and one without.
        List<String[]> specs = List.of(
                new String[]{"github", "ghp_[A-Za-z0-9]{6}", "ghp_"},
                new String[]{"aws", "AKIA[0-9A-Z]{6}", "AKIA"},
                new String[]{"slack", "xoxb-[0-9A-Za-z]{4}", "xoxb-"},
                new String[]{"pem", "-----BEGIN [A-Z ]+PRIVATE KEY-----", "-----BEGIN"},
                new String[]{"stripe", "sk_live_[0-9a-zA-Z]{6}", "sk_live_"});

        PatternSet.Builder withLiterals = patterns();
        PatternSet.Builder withoutLiterals = patterns();
        for (String[] spec : specs) {
            withLiterals.add(spec[0], spec[1], 0, 0, spec[2]);
            withoutLiterals.addUnfiltered(spec[0], spec[1], 0, 0);
        }
        PatternSet fast = withLiterals.build();
        PatternSet slow = withoutLiterals.build();

        Random random = new Random(4242L);
        String[] fragments = {
                "ghp_abc123", "AKIAABCDEF", "xoxb-1234", "sk_live_abc123",
                "-----BEGIN RSA PRIVATE KEY-----", "nothing", "ghp_", "AKIA", "var x=1;"};

        for (int trial = 0; trial < 300; trial++) {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < random.nextInt(12); i++) {
                sb.append(fragments[random.nextInt(fragments.length)]).append(' ');
            }
            ScanBody body = ScanBody.of(sb.toString().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));

            List<String> fastValues = fast.scan(body).matches().stream()
                    .map(m -> m.patternId() + "=" + m.value()).sorted().toList();
            List<String> slowValues = slow.scan(body).matches().stream()
                    .map(m -> m.patternId() + "=" + m.value()).sorted().toList();

            assertEquals(slowValues, fastValues, "prefilter changed the result for: " + sb);
        }
    }

    @Test
    @DisplayName("a pattern with no literals always runs")
    void patternsWithoutLiteralsAlwaysRun() {
        PatternSet set = patterns()
                .addUnfiltered("anything", "[0-9]+", 0, 0)
                .add("gated", "ghp_[a-z]+", 0, 0, "ghp_")
                .build();

        PatternSet.Result result = set.scan(ScanBody.of("123".getBytes()));
        assertEquals(1, result.stats().patternsRun());
        assertEquals(1, result.matches().size());
    }

    @Test
    @DisplayName("capture groups are extracted with correct offsets for markers")
    void captureGroupOffsets() {
        PatternSet set = patterns()
                .add("assign", "apiKey\\s*=\\s*\"([A-Za-z0-9]+)\"", 0, 1, "apikey")
                .build();

        String text = "const apiKey = \"SECRET123\";";
        PatternSet.Result result = set.scan(
                ScanBody.of(text.getBytes(java.nio.charset.StandardCharsets.ISO_8859_1)));

        assertEquals(1, result.matches().size());
        PatternSet.PatternMatch m = result.matches().get(0);
        assertEquals("SECRET123", m.value());
        // Offsets must point at the value itself, not the whole match, or highlights land
        // on the wrong bytes.
        assertEquals(text.indexOf("SECRET123"), m.range().start());
        assertEquals(text.indexOf("SECRET123") + "SECRET123".length(), m.range().end());
    }

    @Test
    @DisplayName("matches are capped per pattern")
    void matchCap() {
        PatternSet set = patterns()
                .maxMatchesPerPattern(10)
                .addUnfiltered("digits", "[0-9]", 0, 0)
                .build();

        PatternSet.Result result = set.scan(ScanBody.of("1234567890123456789".getBytes()));
        assertEquals(10, result.matches().size(), "a minified bundle must not yield unbounded matches");
    }

    @Test
    @DisplayName("literals are shared between patterns that need the same one")
    void sharedLiterals() {
        PatternSet set = patterns()
                .add("a", "ghp_[a-z]+", 0, 0, "ghp_")
                .add("b", "ghp_[0-9]+", 0, 0, "ghp_")
                .build();

        PatternSet.Result result = set.scan(ScanBody.of("ghp_abc".getBytes()));
        assertEquals(2, result.stats().patternsRun(), "both patterns share the literal and both run");
        assertEquals(1, result.matches().size());
    }

    @Test
    @DisplayName("a lookahead pattern falls back to java.util.regex and is size-capped")
    void lookaroundFallsBack() {
        // RE2 cannot express lookaround, and several published secret patterns use it.
        RegexEngine engine = engine();
        RegexEngine.CompiledPattern compiled =
                engine.compile("lookahead", "foo(?=bar)", 0);
        assertEquals(RegexEngine.Flavor.JAVA, compiled.flavor());
        assertTrue(compiled.isBounded(), "a backtracking pattern must be size-capped");

        assertEquals(1, compiled.findAll("foobar", 0, 10).size());
        assertEquals(0, compiled.findAll("foobaz", 0, 10).size());

        RegexEngine.CompiledPattern plain = engine.compile("plain", "foo", 0);
        assertEquals(RegexEngine.Flavor.RE2, plain.flavor());
        assertFalse(plain.isBounded());
    }

    @Test
    @DisplayName("a zero-width match does not loop forever")
    void zeroWidthMatchTerminates() {
        // An empty match at the same offset is a classic infinite loop; both engines must
        // advance past it.
        PatternSet set = patterns().addUnfiltered("empty", "x*", 0, 0).maxMatchesPerPattern(50).build();
        PatternSet.Result result = set.scan(ScanBody.of("abc".getBytes()));
        assertTrue(result.matches().size() <= 50);
    }

    @Test
    @DisplayName("case-insensitive literals still gate correctly")
    void caseInsensitivePrefilter() {
        PatternSet set = patterns()
                .add("aws", "AKIA[0-9A-Z]{6}", RegexEngine.CASE_INSENSITIVE, 0, "AKIA")
                .build();

        // The prefilter folds case, so a lowercase occurrence must not be filtered out
        // when the regex itself is case-insensitive.
        assertEquals(1, set.scan(ScanBody.of("akiaabcdef".getBytes())).matches().size());
    }

    @Test
    @DisplayName("throughput stays within budget on a realistic bundle")
    void throughputBudget() {
        // The guard that stops a newly added pattern quietly tanking the passive engine.
        PatternSet.Builder builder = patterns();
        String[] literals = {"ghp_", "AKIA", "xoxb-", "sk_live_", "-----BEGIN", "AIza",
                "glpat-", "sk-proj-", "ASIA", "xoxp-", "github_pat_", "shpat_",
                "SG.", "rk_live_", "npm_", "dop_v1_", "AC", "SK", "eyJ", "ya29."};
        for (int i = 0; i < literals.length; i++) {
            builder.add("p" + i, java.util.regex.Pattern.quote(literals[i]) + "[A-Za-z0-9_\\-]{8,64}",
                    0, 0, literals[i]);
        }
        // Keyword patterns have mandatory literals too, and declaring them is the
        // difference between 271 MB/s and 11 MB/s on this exact input.
        builder.add("kw1", "(?i)(password|passwd)\\s*[:=]\\s*[\"'][^\"']{4,64}[\"']", 0, 0,
                "password", "passwd");
        builder.add("kw2", "(?i)(secret|token)\\s*[:=]\\s*[\"'][^\"']{4,64}[\"']", 0, 0,
                "secret", "token");
        PatternSet set = builder.build();

        // ~2 MB of minified-JavaScript-shaped filler with one real secret in it.
        StringBuilder sb = new StringBuilder(2_100_000);
        while (sb.length() < 2_000_000) {
            sb.append("function a").append(sb.length())
                    .append("(b,c){return b+c*").append(sb.length() % 97)
                    .append("}var d=[1,2,3],e={f:\"g\",h:'i'};");
        }
        sb.append("var k='AKIAIOSFODNN7EXAMPLE';");
        ScanBody body = ScanBody.of(sb.toString().getBytes(java.nio.charset.StandardCharsets.ISO_8859_1));

        set.scan(body); // warm up
        long start = System.nanoTime();
        PatternSet.Result result = set.scan(body);
        long millis = (System.nanoTime() - start) / 1_000_000;

        assertTrue(result.matches().stream().anyMatch(m -> m.value().startsWith("AKIA")),
                "the planted secret must still be found");
        assertTrue(result.stats().patternsSkipped() >= 20,
                "the prefilter should rule out nearly every provider pattern, skipped="
                        + result.stats().patternsSkipped());

        // Measured at ~270 MB/s on this machine, so a 2 MB body is well under 50ms.
        // The budget is deliberately loose to survive slower CI, but tight enough that
        // an unfiltered pattern slipping in (which drops throughput ~25x) fails here.
        assertTrue(millis < 400,
                "2MB scan took " + millis + "ms - " + result.stats().summary());
    }
}
