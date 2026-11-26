package com.ffffff.spidey.skill;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Splits a {@code SKILL.md} into its YAML frontmatter and its markdown body, and parses the
 * frontmatter.
 *
 * <p>A deliberately small YAML subset - block maps, block lists, inline flow maps and
 * lists, and quoted or bare scalars - rather than a dependency. SnakeYAML is 330 KB and
 * brings a full object-graph deserialiser whose CVE history is entirely about parsing
 * untrusted documents, which is exactly what a shared skill file is. The subset below
 * cannot construct objects, cannot follow anchors and cannot recurse without bound, so the
 * worst a hostile skill file can do is fail to load.
 *
 * <p>Unsupported on purpose: anchors and aliases, multi-document streams, block scalars
 * ({@code |} and {@code >}), tags, and complex keys. Anything the frontmatter genuinely
 * needs to say is expressible without them, and the markdown body below the fence is where
 * prose belongs.
 *
 * <p>The value model matches {@link com.ffffff.miner.core.Json}: {@code Map<String,Object>},
 * {@code List<Object>}, {@code String}, {@code Boolean}, {@code Long}, {@code null}.
 */
public final class Frontmatter {

    /** Guards against a pathologically nested document wedging the parser. */
    private static final int MAX_DEPTH = 16;

    /** A parsed skill file: the frontmatter tree plus everything after the closing fence. */
    public record Document(Map<String, Object> frontmatter, String body) {
    }

    /** Thrown for a malformed skill file. The loader turns this into a visible error row. */
    public static final class ParseException extends RuntimeException {
        private final int line;

        ParseException(String message, int line) {
            super("line " + line + ": " + message);
            this.line = line;
        }

        public int line() {
            return line;
        }
    }

    private Frontmatter() {
    }

    /**
     * Splits and parses a skill file.
     *
     * <p>A file with no frontmatter fence is not an error - it parses to an empty map and
     * the whole file as body. The loader rejects it for lacking an {@code id}, which is a
     * better message than a parse failure.
     */
    public static Document parse(String source) {
        String text = source.replace("\r\n", "\n").replace('\r', '\n');
        if (!text.startsWith("---")) {
            return new Document(Map.of(), text);
        }
        int firstNewline = text.indexOf('\n');
        if (firstNewline < 0) {
            return new Document(Map.of(), text);
        }
        // Only "---" alone on the opening line starts frontmatter.
        if (!text.substring(0, firstNewline).trim().equals("---")) {
            return new Document(Map.of(), text);
        }

        int closeIndex = -1;
        int searchFrom = firstNewline + 1;
        while (searchFrom < text.length()) {
            int lineEnd = text.indexOf('\n', searchFrom);
            String line = lineEnd < 0 ? text.substring(searchFrom) : text.substring(searchFrom, lineEnd);
            if (line.trim().equals("---")) {
                closeIndex = searchFrom;
                break;
            }
            if (lineEnd < 0) {
                break;
            }
            searchFrom = lineEnd + 1;
        }
        if (closeIndex < 0) {
            throw new ParseException("frontmatter opened with --- but never closed", 1);
        }

        String yaml = text.substring(firstNewline + 1, closeIndex);
        int bodyStart = text.indexOf('\n', closeIndex);
        String body = bodyStart < 0 ? "" : text.substring(bodyStart + 1);

        Object parsed = parseYaml(yaml);
        Map<String, Object> map = asMap(parsed);
        return new Document(map, body.strip());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> asMap(Object parsed) {
        if (parsed instanceof Map<?, ?> m) {
            return (Map<String, Object>) m;
        }
        return Map.of();
    }

    /** Parses a standalone YAML fragment. Exposed for the skill editor's Validate button. */
    public static Object parseYaml(String yaml) {
        List<Line> lines = new ArrayList<>();
        int number = 0;
        for (String raw : yaml.split("\n", -1)) {
            number++;
            String withoutComment = stripComment(raw);
            if (withoutComment.isBlank()) {
                continue;
            }
            lines.add(new Line(indentOf(withoutComment), withoutComment.strip(), number));
        }
        if (lines.isEmpty()) {
            return Map.of();
        }
        Cursor cursor = new Cursor(lines);
        Object value = parseBlock(cursor, lines.get(0).indent(), 0);
        if (!cursor.atEnd()) {
            throw new ParseException("unexpected indentation", cursor.peek().number());
        }
        return value;
    }

    // ------------------------------------------------------------------ block parsing

    private static Object parseBlock(Cursor cursor, int indent, int depth) {
        if (depth > MAX_DEPTH) {
            throw new ParseException("nesting deeper than " + MAX_DEPTH, cursor.peek().number());
        }
        if (cursor.peek().content().startsWith("- ") || cursor.peek().content().equals("-")) {
            return parseList(cursor, indent, depth);
        }
        return parseMap(cursor, indent, depth);
    }

    private static Map<String, Object> parseMap(Cursor cursor, int indent, int depth) {
        Map<String, Object> out = new LinkedHashMap<>();
        while (!cursor.atEnd() && cursor.peek().indent() >= indent) {
            Line line = cursor.peek();
            if (line.indent() > indent) {
                throw new ParseException("unexpected indentation in mapping", line.number());
            }
            cursor.next();

            int colon = findKeyColon(line.content());
            if (colon < 0) {
                throw new ParseException("expected 'key: value' but found: " + line.content(), line.number());
            }
            String key = unquote(line.content().substring(0, colon).strip());
            String rest = line.content().substring(colon + 1).strip();

            if (!rest.isEmpty()) {
                out.put(key, foldContinuations(cursor, indent, scalarOrFlow(rest, line.number())));
                continue;
            }
            // Value lives in the block below, if there is one indented further.
            if (!cursor.atEnd() && cursor.peek().indent() > indent) {
                out.put(key, parseBlock(cursor, cursor.peek().indent(), depth + 1));
            } else if (!cursor.atEnd() && cursor.peek().indent() == indent
                    && cursor.peek().content().startsWith("-")) {
                // A list written at the same indentation as its key, which YAML permits.
                out.put(key, parseList(cursor, indent, depth + 1));
            } else {
                out.put(key, null);
            }
        }
        return out;
    }

    private static List<Object> parseList(Cursor cursor, int indent, int depth) {
        List<Object> out = new ArrayList<>();
        while (!cursor.atEnd() && cursor.peek().indent() == indent
                && (cursor.peek().content().startsWith("- ") || cursor.peek().content().equals("-"))) {
            Line line = cursor.next();
            String item = line.content().equals("-") ? "" : line.content().substring(2).strip();

            if (item.isEmpty()) {
                if (!cursor.atEnd() && cursor.peek().indent() > indent) {
                    out.add(parseBlock(cursor, cursor.peek().indent(), depth + 1));
                } else {
                    out.add(null);
                }
                continue;
            }
            // "- key: value" begins a map whose remaining keys are indented to the key,
            // which is two columns past the dash.
            int colon = findKeyColon(item);
            if (colon >= 0 && !item.startsWith("{") && !item.startsWith("[")) {
                Map<String, Object> entry = new LinkedHashMap<>();
                String key = unquote(item.substring(0, colon).strip());
                String rest = item.substring(colon + 1).strip();
                int childIndent = indent + 2;
                if (!rest.isEmpty()) {
                    entry.put(key, foldContinuations(cursor, childIndent, scalarOrFlow(rest, line.number())));
                } else if (!cursor.atEnd() && cursor.peek().indent() > childIndent) {
                    entry.put(key, parseBlock(cursor, cursor.peek().indent(), depth + 1));
                } else if (startsSameIndentList(cursor, childIndent)) {
                    entry.put(key, parseList(cursor, childIndent, depth + 1));
                } else {
                    entry.put(key, null);
                }
                while (!cursor.atEnd() && cursor.peek().indent() == childIndent
                        && !cursor.peek().content().startsWith("- ")) {
                    entry.putAll(parseMapLine(cursor, childIndent, depth));
                }
                out.add(entry);
            } else {
                out.add(scalarOrFlow(item, line.number()));
            }
        }
        return out;
    }

    /** One {@code key: value} line of a map that began on a list dash. */
    private static Map<String, Object> parseMapLine(Cursor cursor, int indent, int depth) {
        Line line = cursor.next();
        int colon = findKeyColon(line.content());
        if (colon < 0) {
            throw new ParseException("expected 'key: value' but found: " + line.content(), line.number());
        }
        Map<String, Object> one = new LinkedHashMap<>();
        String key = unquote(line.content().substring(0, colon).strip());
        String rest = line.content().substring(colon + 1).strip();
        if (!rest.isEmpty()) {
            one.put(key, foldContinuations(cursor, indent, scalarOrFlow(rest, line.number())));
        } else if (!cursor.atEnd() && cursor.peek().indent() > indent) {
            one.put(key, parseBlock(cursor, cursor.peek().indent(), depth + 1));
        } else if (startsSameIndentList(cursor, indent)) {
            one.put(key, parseList(cursor, indent, depth + 1));
        } else {
            one.put(key, null);
        }
        return one;
    }

    /**
     * Whether the next line is a list written at the same indentation as the key above it.
     *
     * <p>YAML permits it, and it is what common emitters - PyYAML's default among them - write
     * for every list, including {@code payloads:} inside a checklist item. Accepted only at the
     * top level before, so a generated skill failed to load at its first payload.
     */
    private static boolean startsSameIndentList(Cursor cursor, int indent) {
        if (cursor.atEnd() || cursor.peek().indent() != indent) {
            return false;
        }
        String content = cursor.peek().content();
        return content.startsWith("- ") || content.equals("-");
    }

    // ------------------------------------------------------------------ scalars and flows

    private static Object scalarOrFlow(String text, int lineNumber) {
        if (text.startsWith("{")) {
            return parseFlowMap(text, lineNumber);
        }
        if (text.startsWith("[")) {
            return parseFlowList(text, lineNumber);
        }
        return scalar(text);
    }

    /**
     * Consumes the continuation lines of a plain multi-line scalar and folds them in.
     *
     * <p>YAML lets a bare scalar run across several more-indented lines, joined with spaces.
     * Skill authors reach for this constantly, because a {@code rationale:} worth reading is
     * longer than one line and nobody wants to write it as one. A continuation is any deeper
     * line that is neither a {@code key: value} nor a list item - those start new structure
     * and must not be swallowed.
     *
     * <p>Only applies to bare scalars. A quoted or flow value is already complete.
     */
    private static Object foldContinuations(Cursor cursor, int keyIndent, Object firstValue) {
        if (!(firstValue instanceof String text)) {
            return firstValue;
        }
        StringBuilder folded = null;
        while (!cursor.atEnd()) {
            Line next = cursor.peek();
            if (next.indent() <= keyIndent) {
                break;
            }
            String content = next.content();
            if (content.startsWith("- ") || content.equals("-") || findKeyColon(content) >= 0) {
                break;
            }
            if (folded == null) {
                folded = new StringBuilder(text);
            }
            folded.append(' ').append(content);
            cursor.next();
        }
        return folded == null ? text : folded.toString();
    }

    private static Map<String, Object> parseFlowMap(String text, int lineNumber) {
        String inner = trimDelimiters(text, '{', '}', lineNumber);
        Map<String, Object> out = new LinkedHashMap<>();
        for (String part : splitTopLevel(inner)) {
            if (part.isBlank()) {
                continue;
            }
            int colon = findKeyColon(part);
            if (colon < 0) {
                throw new ParseException("expected 'key: value' inside {}: " + part, lineNumber);
            }
            out.put(unquote(part.substring(0, colon).strip()),
                    scalarOrFlow(part.substring(colon + 1).strip(), lineNumber));
        }
        return out;
    }

    private static List<Object> parseFlowList(String text, int lineNumber) {
        String inner = trimDelimiters(text, '[', ']', lineNumber);
        List<Object> out = new ArrayList<>();
        for (String part : splitTopLevel(inner)) {
            if (!part.isBlank()) {
                out.add(scalarOrFlow(part.strip(), lineNumber));
            }
        }
        return out;
    }

    private static String trimDelimiters(String text, char open, char close, int lineNumber) {
        if (text.charAt(text.length() - 1) != close) {
            throw new ParseException("unterminated " + open + close, lineNumber);
        }
        return text.substring(1, text.length() - 1);
    }

    /** Splits on commas that are not inside quotes or a nested flow collection. */
    private static List<String> splitTopLevel(String s) {
        List<String> parts = new ArrayList<>();
        int depth = 0;
        char quote = 0;
        StringBuilder current = new StringBuilder();
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                current.append(c);
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            switch (c) {
                case '\'', '"' -> {
                    quote = c;
                    current.append(c);
                }
                case '{', '[' -> {
                    depth++;
                    current.append(c);
                }
                case '}', ']' -> {
                    depth--;
                    current.append(c);
                }
                case ',' -> {
                    if (depth == 0) {
                        parts.add(current.toString());
                        current.setLength(0);
                    } else {
                        current.append(c);
                    }
                }
                default -> current.append(c);
            }
        }
        parts.add(current.toString());
        return parts;
    }

    private static Object scalar(String raw) {
        String text = raw.strip();
        if (text.isEmpty() || text.equals("~") || text.equals("null")) {
            return null;
        }
        if ((text.startsWith("\"") && text.endsWith("\"") && text.length() > 1)
                || (text.startsWith("'") && text.endsWith("'") && text.length() > 1)) {
            return unquote(text);
        }
        if (text.equals("true") || text.equals("false")) {
            return Boolean.valueOf(text);
        }
        // Bare integers only. Regexes are full of dots and digits, and turning "1.2.3" into
        // a number would silently corrupt a pattern.
        if (isInteger(text)) {
            try {
                return Long.valueOf(text);
            } catch (NumberFormatException e) {
                return text;
            }
        }
        return text;
    }

    private static boolean isInteger(String s) {
        int start = (s.charAt(0) == '-' || s.charAt(0) == '+') ? 1 : 0;
        if (start >= s.length()) {
            return false;
        }
        for (int i = start; i < s.length(); i++) {
            if (s.charAt(i) < '0' || s.charAt(i) > '9') {
                return false;
            }
        }
        return true;
    }

    private static String unquote(String s) {
        if (s.length() >= 2) {
            char first = s.charAt(0);
            char last = s.charAt(s.length() - 1);
            if (first == last && (first == '"' || first == '\'')) {
                String inner = s.substring(1, s.length() - 1);
                // Double quotes take backslash escapes; single quotes are literal, which is
                // why every regex in the skill pack is written in single quotes. The one escape
                // single quotes have is YAML's '' for a quote: without it, a payload written
                // '''' (one quote) was sent as two, and every quote probe went out doubled.
                return first == '"' ? unescape(inner) : inner.replace("''", "'");
            }
        }
        return s;
    }

    private static String unescape(String s) {
        if (s.indexOf('\\') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c == '\\' && i + 1 < s.length()) {
                char next = s.charAt(++i);
                switch (next) {
                    case 'n' -> out.append('\n');
                    case 't' -> out.append('\t');
                    case 'r' -> out.append('\r');
                    case '"' -> out.append('"');
                    case '\\' -> out.append('\\');
                    default -> out.append('\\').append(next);
                }
            } else {
                out.append(c);
            }
        }
        return out.toString();
    }

    // ------------------------------------------------------------------ lexing helpers

    /**
     * Finds the colon that separates a key from its value, ignoring colons inside quotes.
     *
     * <p>Requires the colon to be followed by whitespace or end-of-line, so that a bare
     * {@code http://host} value and a regex containing {@code (?:...)} are not mistaken for
     * mappings.
     */
    private static int findKeyColon(String s) {
        char quote = 0;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
                continue;
            }
            if (c == '{' || c == '[') {
                return -1;
            }
            if (c == ':' && (i + 1 == s.length() || s.charAt(i + 1) == ' ')) {
                return i;
            }
        }
        return -1;
    }

    /** Strips a trailing {@code #} comment that is not inside quotes. */
    private static String stripComment(String line) {
        char quote = 0;
        for (int i = 0; i < line.length(); i++) {
            char c = line.charAt(i);
            if (quote != 0) {
                if (c == quote) {
                    quote = 0;
                }
                continue;
            }
            if (c == '"' || c == '\'') {
                quote = c;
                continue;
            }
            if (c == '#' && (i == 0 || line.charAt(i - 1) == ' ')) {
                return line.substring(0, i);
            }
        }
        return line;
    }

    private static int indentOf(String line) {
        int i = 0;
        while (i < line.length() && line.charAt(i) == ' ') {
            i++;
        }
        return i;
    }

    private record Line(int indent, String content, int number) {
    }

    private static final class Cursor {
        private final List<Line> lines;
        private int index;

        Cursor(List<Line> lines) {
            this.lines = lines;
        }

        boolean atEnd() {
            return index >= lines.size();
        }

        Line peek() {
            return lines.get(index);
        }

        Line next() {
            return lines.get(index++);
        }
    }
}
