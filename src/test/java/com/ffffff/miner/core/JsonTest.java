package com.ffffff.miner.core;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class JsonTest {

    @Test
    @DisplayName("round-trips the value model")
    void roundTrip() {
        Map<String, Object> original = new LinkedHashMap<>();
        original.put("string", "hello");
        original.put("bool", true);
        original.put("long", 42L);
        original.put("double", 1.5d);
        original.put("null", null);
        original.put("list", List.of("a", 1L, false));
        original.put("nested", Map.of("k", "v"));

        Map<String, Object> parsed = Json.readObject(Json.write(original));

        assertEquals("hello", parsed.get("string"));
        assertEquals(Boolean.TRUE, parsed.get("bool"));
        assertEquals(42L, parsed.get("long"));
        assertEquals(1.5d, parsed.get("double"));
        assertNull(parsed.get("null"));
        assertEquals(List.of("a", 1L, false), parsed.get("list"));
        assertEquals(Map.of("k", "v"), parsed.get("nested"));
    }

    @Test
    @DisplayName("escapes quotes, backslashes, newlines and control characters")
    void escaping() {
        // Findings carry attacker-controlled strings lifted out of JavaScript files, so
        // the writer has to survive whatever ends up in them.
        String nasty = "quote\" backslash\\ newline\n tab\t control unicode ";
        Map<String, Object> parsed = Json.readObject(Json.write(Map.of("k", nasty)));
        assertEquals(nasty, parsed.get("k"));
    }

    @Test
    @DisplayName("parses unicode escapes and nested structures")
    void parsesEscapes() {
        Object value = Json.read("{\"a\":\"\\u0041\\n\",\"b\":[{\"c\":-1},{\"d\":2.5e2}]}");
        Map<?, ?> map = (Map<?, ?>) value;
        assertEquals("A\n", map.get("a"));
        List<?> list = (List<?>) map.get("b");
        assertEquals(-1L, ((Map<?, ?>) list.get(0)).get("c"));
        assertEquals(250.0d, ((Map<?, ?>) list.get(1)).get("d"));
    }

    @Test
    @DisplayName("empty containers survive a round trip")
    void emptyContainers() {
        assertEquals(Map.of(), Json.readObject(Json.write(Map.of())));
        Map<String, Object> withEmpties = new LinkedHashMap<>();
        withEmpties.put("list", List.of());
        withEmpties.put("map", Map.of());
        Map<String, Object> parsed = Json.readObject(Json.write(withEmpties));
        assertEquals(List.of(), parsed.get("list"));
        assertEquals(Map.of(), parsed.get("map"));
    }

    @Test
    @DisplayName("rejects malformed input instead of returning half-parsed data")
    void rejectsMalformed() {
        assertThrows(Json.JsonException.class, () -> Json.read("{"));
        assertThrows(Json.JsonException.class, () -> Json.read("{\"a\":}"));
        assertThrows(Json.JsonException.class, () -> Json.read("{\"a\":1} trailing"));
        assertThrows(Json.JsonException.class, () -> Json.read("[1,]"));
        assertThrows(Json.JsonException.class, () -> Json.read(""));
    }

    @Test
    @DisplayName("NaN and Infinity are written as null, since JSON has no such literals")
    void nonFiniteDoubles() {
        String json = Json.write(Map.of("nan", Double.NaN, "inf", Double.POSITIVE_INFINITY));
        assertTrue(json.contains("null"), json);
        Json.read(json); // must still parse
    }
}
