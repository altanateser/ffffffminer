package com.ffffff.miner.core;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A minimal, dependency-free JSON reader and writer for <em>our own</em> on-disk data.
 *
 * <p>Montoya ships a perfectly good JSON API, but every one of its constructors routes
 * through {@code ObjectFactoryLocator.FACTORY}, which Burp only populates at extension
 * load. That makes it unusable in unit tests and unusable from a static initialiser, and
 * our settings and findings stores must be testable outside Burp. Montoya's parser is
 * still the right choice for <em>external</em> JSON (source maps, registry responses)
 * where we are inside Burp and the input is hostile.
 *
 * <p>The value model is deliberately small: {@code Map<String,Object>}, {@code List<Object>},
 * {@code String}, {@code Boolean}, {@code Long}, {@code Double}, {@code null}.
 */
public final class Json {

    private Json() {
    }

    // ---------------------------------------------------------------- writing

    /** Serialises to pretty-printed JSON with two-space indentation. */
    public static String write(Object value) {
        StringBuilder out = new StringBuilder(256);
        writeValue(out, value, 0);
        out.append('\n');
        return out.toString();
    }

    /**
     * Serialises to a single line, with no newlines anywhere inside.
     *
     * <p>Required by the append-only findings log, which is JSON Lines: one record per
     * line, so a crash mid-write costs exactly one truncated line rather than the file.
     */
    public static String writeCompact(Object value) {
        StringBuilder out = new StringBuilder(256);
        writeCompactValue(out, value);
        return out.toString();
    }

    private static void writeCompactValue(StringBuilder out, Object value) {
        switch (value) {
            case null -> out.append("null");
            case String s -> writeString(out, s);
            case Boolean b -> out.append(b.booleanValue());
            case Double d -> writeDouble(out, d);
            case Float f -> writeDouble(out, f.doubleValue());
            case Number n -> out.append(n.longValue());
            case Map<?, ?> m -> {
                out.append('{');
                int i = 0;
                for (Map.Entry<?, ?> e : m.entrySet()) {
                    if (i++ > 0) {
                        out.append(',');
                    }
                    writeString(out, String.valueOf(e.getKey()));
                    out.append(':');
                    writeCompactValue(out, e.getValue());
                }
                out.append('}');
            }
            case List<?> l -> {
                out.append('[');
                for (int i = 0; i < l.size(); i++) {
                    if (i > 0) {
                        out.append(',');
                    }
                    writeCompactValue(out, l.get(i));
                }
                out.append(']');
            }
            default -> writeString(out, value.toString());
        }
    }

    private static void writeValue(StringBuilder out, Object value, int depth) {
        switch (value) {
            case null -> out.append("null");
            case String s -> writeString(out, s);
            case Boolean b -> out.append(b.booleanValue());
            case Double d -> writeDouble(out, d);
            case Float f -> writeDouble(out, f.doubleValue());
            case Number n -> out.append(n.longValue());
            case Map<?, ?> m -> writeObject(out, m, depth);
            case List<?> l -> writeArray(out, l, depth);
            default -> writeString(out, value.toString());
        }
    }

    private static void writeDouble(StringBuilder out, double d) {
        // JSON has no NaN or Infinity; emit null rather than invalid output.
        if (Double.isNaN(d) || Double.isInfinite(d)) {
            out.append("null");
        } else {
            out.append(d);
        }
    }

    private static void writeObject(StringBuilder out, Map<?, ?> map, int depth) {
        if (map.isEmpty()) {
            out.append("{}");
            return;
        }
        out.append("{\n");
        int i = 0;
        for (Map.Entry<?, ?> e : map.entrySet()) {
            indent(out, depth + 1);
            writeString(out, String.valueOf(e.getKey()));
            out.append(": ");
            writeValue(out, e.getValue(), depth + 1);
            if (++i < map.size()) {
                out.append(',');
            }
            out.append('\n');
        }
        indent(out, depth);
        out.append('}');
    }

    private static void writeArray(StringBuilder out, List<?> list, int depth) {
        if (list.isEmpty()) {
            out.append("[]");
            return;
        }
        out.append("[\n");
        for (int i = 0; i < list.size(); i++) {
            indent(out, depth + 1);
            writeValue(out, list.get(i), depth + 1);
            if (i < list.size() - 1) {
                out.append(',');
            }
            out.append('\n');
        }
        indent(out, depth);
        out.append(']');
    }

    private static void indent(StringBuilder out, int depth) {
        out.append("  ".repeat(depth));
    }

    private static void writeString(StringBuilder out, String s) {
        out.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                case '\b' -> out.append("\\b");
                case '\f' -> out.append("\\f");
                default -> {
                    // Escape controls and U+2028/U+2029, which break JS consumers.
                    if (c < 0x20 || c == '\u2028' || c == '\u2029') {
                        out.append(String.format("\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
                }
            }
        }
        out.append('"');
    }

    // ---------------------------------------------------------------- reading

    /** Thrown for malformed input. Callers treat this as "corrupt file, use defaults". */
    public static final class JsonException extends RuntimeException {
        JsonException(String message) {
            super(message);
        }
    }

    /** Parses JSON text into the value model described in the class javadoc. */
    public static Object read(String json) {
        Parser p = new Parser(json);
        p.skipWhitespace();
        Object value = p.readValue();
        p.skipWhitespace();
        if (!p.atEnd()) {
            throw new JsonException("trailing content at offset " + p.pos);
        }
        return value;
    }

    /** Convenience for the common case; returns an empty map if the root is not an object. */
    @SuppressWarnings("unchecked")
    public static Map<String, Object> readObject(String json) {
        Object value = read(json);
        return (value instanceof Map) ? (Map<String, Object>) value : new LinkedHashMap<>();
    }

    private static final class Parser {
        private final String s;
        private int pos;

        Parser(String s) {
            this.s = s;
        }

        boolean atEnd() {
            return pos >= s.length();
        }

        void skipWhitespace() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\n' || c == '\r') {
                    pos++;
                } else {
                    break;
                }
            }
        }

        Object readValue() {
            if (atEnd()) {
                throw new JsonException("unexpected end of input");
            }
            char c = s.charAt(pos);
            return switch (c) {
                case '{' -> readObjectValue();
                case '[' -> readArray();
                case '"' -> readString();
                case 't' -> readLiteral("true", Boolean.TRUE);
                case 'f' -> readLiteral("false", Boolean.FALSE);
                case 'n' -> readLiteral("null", null);
                default -> readNumber();
            };
        }

        private Object readLiteral(String literal, Object value) {
            if (!s.startsWith(literal, pos)) {
                throw new JsonException("invalid literal at offset " + pos);
            }
            pos += literal.length();
            return value;
        }

        private Map<String, Object> readObjectValue() {
            expect('{');
            Map<String, Object> map = new LinkedHashMap<>();
            skipWhitespace();
            if (peek() == '}') {
                pos++;
                return map;
            }
            while (true) {
                skipWhitespace();
                String key = readString();
                skipWhitespace();
                expect(':');
                skipWhitespace();
                map.put(key, readValue());
                skipWhitespace();
                char c = next();
                if (c == '}') {
                    return map;
                }
                if (c != ',') {
                    throw new JsonException("expected ',' or '}' at offset " + (pos - 1));
                }
            }
        }

        private List<Object> readArray() {
            expect('[');
            List<Object> list = new ArrayList<>();
            skipWhitespace();
            if (peek() == ']') {
                pos++;
                return list;
            }
            while (true) {
                skipWhitespace();
                list.add(readValue());
                skipWhitespace();
                char c = next();
                if (c == ']') {
                    return list;
                }
                if (c != ',') {
                    throw new JsonException("expected ',' or ']' at offset " + (pos - 1));
                }
            }
        }

        private String readString() {
            expect('"');
            StringBuilder sb = new StringBuilder();
            while (true) {
                char c = next();
                if (c == '"') {
                    return sb.toString();
                }
                if (c != '\\') {
                    sb.append(c);
                    continue;
                }
                char esc = next();
                switch (esc) {
                    case '"' -> sb.append('"');
                    case '\\' -> sb.append('\\');
                    case '/' -> sb.append('/');
                    case 'n' -> sb.append('\n');
                    case 'r' -> sb.append('\r');
                    case 't' -> sb.append('\t');
                    case 'b' -> sb.append('\b');
                    case 'f' -> sb.append('\f');
                    case 'u' -> {
                        if (pos + 4 > s.length()) {
                            throw new JsonException("truncated \\u escape at offset " + pos);
                        }
                        sb.append((char) Integer.parseInt(s.substring(pos, pos + 4), 16));
                        pos += 4;
                    }
                    default -> throw new JsonException("bad escape '\\" + esc + "' at offset " + pos);
                }
            }
        }

        private Object readNumber() {
            int start = pos;
            if (peek() == '-' || peek() == '+') {
                pos++;
            }
            boolean floating = false;
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c >= '0' && c <= '9') {
                    pos++;
                } else if (c == '.' || c == 'e' || c == 'E' || c == '-' || c == '+') {
                    floating = floating || c == '.' || c == 'e' || c == 'E';
                    pos++;
                } else {
                    break;
                }
            }
            String text = s.substring(start, pos);
            if (text.isEmpty()) {
                throw new JsonException("expected a value at offset " + start);
            }
            try {
                return floating ? (Object) Double.valueOf(text) : (Object) Long.valueOf(text);
            } catch (NumberFormatException e) {
                throw new JsonException("bad number '" + text + "' at offset " + start);
            }
        }

        private char peek() {
            return atEnd() ? '\0' : s.charAt(pos);
        }

        private char next() {
            if (atEnd()) {
                throw new JsonException("unexpected end of input");
            }
            return s.charAt(pos++);
        }

        private void expect(char c) {
            if (next() != c) {
                throw new JsonException("expected '" + c + "' at offset " + (pos - 1));
            }
        }
    }
}
