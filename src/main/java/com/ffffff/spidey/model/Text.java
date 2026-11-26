package com.ffffff.spidey.model;

/**
 * Small text helpers that would otherwise be one-line regexes.
 *
 * <p>spidEy keeps {@code java.util.regex} out of its own code entirely - every pattern goes
 * through RE2 - and {@code String.replaceAll} is that engine wearing a different name.
 */
public final class Text {

    private Text() {
    }

    /** Every run of whitespace becomes a single space; leading and trailing whitespace go. */
    public static String collapseWhitespace(String text) {
        if (text == null || text.isEmpty()) {
            return "";
        }
        StringBuilder out = new StringBuilder(text.length());
        boolean pendingSpace = false;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (Character.isWhitespace(c)) {
                pendingSpace = out.length() > 0;
            } else {
                if (pendingSpace) {
                    out.append(' ');
                    pendingSpace = false;
                }
                out.append(c);
            }
        }
        return out.toString();
    }
}
