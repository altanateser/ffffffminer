package com.ffffff.spidey.llm;

import com.ffffff.miner.core.DefaultRegexEngine;
import com.ffffff.miner.logging.MinerLog;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class RedactorAndBudgetTest {

    private static Redactor redactor() {
        return new Redactor(new DefaultRegexEngine(new MinerLog(null, 200).tagged("test")));
    }

    @Test
    @DisplayName("credentials are replaced, and the shape is kept so analysis still works")
    void redactsCredentials() {
        String text = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghij";
        String redacted = redactor().redact(text);

        assertFalse(redacted.contains("eyJzdWIiOiIxMjM0In0"), redacted);
        assertTrue(redacted.contains("<JWT>") || redacted.contains("<TOKEN>"), redacted);
        // The header name survives: a model that cannot see the endpoint is authenticated
        // cannot reason about its authorization, which is most of what we want from it.
        assertTrue(redacted.startsWith("Authorization:"), redacted);
    }

    @Test
    @DisplayName("secrets in bodies go, but the field name stays")
    void redactsSecretsKeepingFieldNames() {
        String redacted = redactor().redact("{\"username\":\"al\",\"password\":\"hunter2seventeen\"}");

        assertFalse(redacted.contains("hunter2seventeen"), redacted);
        assertTrue(redacted.contains("password"), "the field name is the signal: " + redacted);
    }

    @Test
    @DisplayName("PII and key material are replaced")
    void redactsPii() {
        Redactor r = redactor();
        assertFalse(r.redact("contact al@example.com now").contains("al@example.com"));
        assertFalse(r.redact("AKIAIOSFODNN7EXAMPLE").contains("AKIAIOSFODNN7EXAMPLE"));
        assertFalse(r.redact("card 4111 1111 1111 1111").contains("4111 1111 1111 1111"));
    }

    @Test
    @DisplayName("ordinary traffic passes through untouched")
    void leavesNormalTextAlone() {
        String text = "GET /api/v2/orders/{id} query params: page, sort";
        assertEquals(text, redactor().redact(text));
    }

    @Test
    @DisplayName("token estimation reflects HTTP density, not prose")
    void tokenEstimationIsCalibrated() {
        String jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dBjftJeZ4CVPmB92K27uhbUJU1p";
        String prose = "The quick brown fox jumps over the lazy dog and keeps on running.";

        int jwtTokens = TokenBudget.estimate(jwt, TokenBudget.Kind.BASE64_OR_HEX);
        int proseTokens = TokenBudget.estimate(prose, TokenBudget.Kind.PROSE);

        // Same order of length, wildly different cost. chars/4 would call these equal and be
        // wrong in the direction that silently overflows the context window.
        assertTrue(jwtTokens > proseTokens * 3,
                "base64 must cost far more per character than prose: " + jwtTokens + " vs " + proseTokens);
    }

    @Test
    @DisplayName("dense base64 is classified as such automatically")
    void classifiesDenseText() {
        assertEquals(TokenBudget.Kind.BASE64_OR_HEX,
                TokenBudget.classify("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlqa2xtbm9wcXJz"));
        assertEquals(TokenBudget.Kind.JSON_BODY, TokenBudget.classify("{\"a\":1,\"b\":\"two\"}"));
        assertEquals(TokenBudget.Kind.HTML_XML, TokenBudget.classify("<div class='x'>hello</div>"));
    }

    @Test
    @DisplayName("content allowance leaves room for instructions and for the answer")
    void allowanceReservesRoom() {
        int allowance = TokenBudget.contentAllowance(16384, 800, 1600);

        assertTrue(allowance < 16384 * TokenBudget.CONTENT_SHARE, "must reserve for prompt and generation");
        assertTrue(allowance > 4000, "but must still leave a usable working set: " + allowance);
    }

    @Test
    @DisplayName("truncation happens at the end, visibly, rather than silently at the front")
    void truncationIsVisible() {
        String long_ = "x".repeat(10_000);
        String fitted = TokenBudget.fit(long_, 100, TokenBudget.Kind.MIXED);

        assertTrue(fitted.length() < long_.length());
        assertTrue(fitted.endsWith("[truncated by spidEy]"),
                "our truncation must announce itself; Ollama's silently drops the front");
    }

    @Test
    @DisplayName("the loopback assertion accepts localhost and refuses a remote host")
    void loopbackAssertion() {
        assertTrue(LocalHttp.isLoopback("http://127.0.0.1:11434"));
        assertTrue(LocalHttp.isLoopback("http://localhost:1234"));
        assertFalse(LocalHttp.isLoopback("http://example.com:11434"),
                "'local' must mean local, or the privacy claim made to a client is false");
        assertFalse(LocalHttp.isLoopback("not a url"));
    }
}
