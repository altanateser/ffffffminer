package com.ffffff.spidey.skill;

import com.ffffff.spidey.model.Payload;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Turns a parsed frontmatter tree into a {@link Skill}.
 *
 * <p>Lenient about shape, strict about identity. A missing {@code impact} defaults, a
 * payload written as a bare string still works, and a single value where a list was
 * expected is accepted - because the alternative is a tester losing an afternoon to a YAML
 * indentation error in a file they pasted from a writeup. Only {@code id} is mandatory,
 * since without it the skill cannot be overridden, referenced, or given a stable checklist
 * item id.
 */
public final class SkillParser {

    /** Thrown when a file cannot become a skill at all. */
    public static final class InvalidSkillException extends RuntimeException {
        InvalidSkillException(String message) {
            super(message);
        }
    }

    private SkillParser() {
    }

    public static Skill parse(String source, String origin) {
        Frontmatter.Document doc = Frontmatter.parse(source);
        Map<String, Object> fm = doc.frontmatter();

        String id = str(fm.get("id"));
        if (id == null || id.isBlank()) {
            throw new InvalidSkillException(origin + ": no 'id' in frontmatter");
        }

        return new Skill(
                id.trim(),
                str(fm.get("name")),
                num(fm.get("version"), 1),
                bool(fm.get("enabled"), true),
                str(fm.get("title")),
                strings(fm.get("owasp")),
                matchRule(fm.get("match")),
                captures(fm.get("capture")),
                checklist(fm.get("checklist")),
                strings(fm.get("references")),
                doc.body(),
                origin);
    }

    // ------------------------------------------------------------------ sections

    private static MatchRule matchRule(Object node) {
        if (!(node instanceof Map<?, ?> map)) {
            return MatchRule.empty();
        }
        return new MatchRule(
                conditions(map.get("all")),
                conditions(map.get("any")),
                conditions(map.get("none")));
    }

    /**
     * A condition list. Each entry is a single-key map ({@code - request.method: POST}).
     *
     * <p>An entry carrying several keys is expanded into several conditions rather than
     * rejected. YAML makes it easy to under-indent a continuation line, and reading that as
     * "all of these" is what the author meant every time.
     */
    private static List<Condition> conditions(Object node) {
        List<Condition> out = new ArrayList<>();
        if (node instanceof List<?> list) {
            for (Object entry : list) {
                if (entry instanceof Map<?, ?> map) {
                    for (Map.Entry<?, ?> e : map.entrySet()) {
                        out.add(new Condition(String.valueOf(e.getKey()), scalarText(e.getValue())));
                    }
                } else if (entry != null) {
                    // A bare verb with no operand, e.g. "- endpoint.authenticated".
                    out.add(new Condition(String.valueOf(entry), ""));
                }
            }
        } else if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.add(new Condition(String.valueOf(e.getKey()), scalarText(e.getValue())));
            }
        }
        return out;
    }

    private static Map<String, String> captures(Object node) {
        Map<String, String> out = new LinkedHashMap<>();
        if (node instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                out.put(String.valueOf(e.getKey()), scalarText(e.getValue()));
            }
        }
        return out;
    }

    private static String blankToEmpty(String text) {
        return text == null ? "" : text.strip();
    }

    private static String orDefault(String own, String fallback) {
        return own == null || own.isBlank() ? fallback : own;
    }

    private static List<ChecklistTemplate> checklist(Object node) {
        List<ChecklistTemplate> out = new ArrayList<>();
        if (!(node instanceof List<?> list)) {
            return out;
        }
        int position = 0;
        for (Object entry : list) {
            position++;
            if (!(entry instanceof Map<?, ?> map)) {
                continue;
            }
            String id = str(map.get("id"));
            if (id == null || id.isBlank()) {
                // Positional fallback keeps the item id stable as long as ordering holds.
                id = "test-" + position;
            }
            out.add(new ChecklistTemplate(
                    id.trim(),
                    str(map.get("title")),
                    str(map.get("rationale")),
                    (int) num(map.get("impact"), 3),
                    (int) num(map.get("effort"), 2),
                    dbl(map.get("likelihood"), 1.0),
                    payloads(map.get("payloads"), blankToEmpty(str(map.get("where"))),
                            blankToEmpty(str(map.get("expect")))),
                    strings(map.get("references")),
                    strings(map.get("owasp")),
                    matchRule(map.get("when"))));
        }
        return out;
    }

    /**
     * Payloads, written either as {@code {name: x, value: y}} or as a bare string.
     *
     * <p>The bare form matters more than it looks: most payload lists are pasted from notes
     * as a plain list of values, and demanding a name for each one would make authoring a
     * skill feel like filling in a form.
     */
    /**
     * @param itemWhere  the test's own {@code where}, used for payloads that do not say
     * @param itemExpect the test's own {@code expect}, likewise - what success looks like is
     *                   usually a property of the test rather than of each value
     */
    private static List<Payload> payloads(Object node, String itemWhere, String itemExpect) {
        List<Payload> out = new ArrayList<>();
        if (!(node instanceof List<?> list)) {
            return out;
        }
        for (Object entry : list) {
            if (entry instanceof Map<?, ?> map) {
                String value = scalarText(map.get("value"));
                String name = str(map.get("name"));
                out.add(new Payload(
                        name == null || name.isBlank() ? abbreviate(value) : name,
                        value,
                        str(map.get("note")),
                        bool(map.get("destructive"), false),
                        orDefault(str(map.get("where")), itemWhere),
                        orDefault(str(map.get("expect")), itemExpect)));
            } else if (entry != null) {
                String value = scalarText(entry);
                out.add(new Payload(abbreviate(value), value, "", false, itemWhere, itemExpect));
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ scalars

    private static String abbreviate(String value) {
        String oneLine = value.replace('\n', ' ').strip();
        return oneLine.length() <= 40 ? oneLine : oneLine.substring(0, 39) + "…";
    }

    private static String str(Object o) {
        return o == null ? null : String.valueOf(o);
    }

    /** Renders a scalar back to the text a matcher expects, preserving numbers exactly. */
    private static String scalarText(Object o) {
        return switch (o) {
            case null -> "";
            case Boolean b -> b.toString();
            case Long l -> l.toString();
            case List<?> list -> list.stream().map(SkillParser::scalarText)
                    .reduce((a, b) -> a + "," + b).orElse("");
            default -> String.valueOf(o);
        };
    }

    private static long num(Object o, long fallback) {
        return switch (o) {
            case Long l -> l;
            case Number n -> n.longValue();
            case String s -> {
                try {
                    yield Long.parseLong(s.trim());
                } catch (NumberFormatException e) {
                    yield fallback;
                }
            }
            case null, default -> fallback;
        };
    }

    private static double dbl(Object o, double fallback) {
        return switch (o) {
            case Number n -> n.doubleValue();
            case String s -> {
                try {
                    yield Double.parseDouble(s.trim());
                } catch (NumberFormatException e) {
                    yield fallback;
                }
            }
            case null, default -> fallback;
        };
    }

    private static boolean bool(Object o, boolean fallback) {
        return switch (o) {
            case Boolean b -> b;
            case String s -> Boolean.parseBoolean(s.trim());
            case null, default -> fallback;
        };
    }

    /** A list of strings, tolerating a single bare value written where a list was meant. */
    private static List<String> strings(Object node) {
        if (node == null) {
            return List.of();
        }
        if (node instanceof List<?> list) {
            return list.stream().filter(java.util.Objects::nonNull)
                    .map(SkillParser::scalarText).filter(s -> !s.isBlank()).toList();
        }
        String single = scalarText(node);
        return single.isBlank() ? List.of() : List.of(single);
    }
}
