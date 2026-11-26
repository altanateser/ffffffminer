package com.ffffff.miner.js.secrets;

import com.ffffff.miner.core.Confidence;
import com.ffffff.miner.core.Severity;

import java.util.List;

/**
 * One secret-detection rule.
 *
 * <p>Two tiers exist, and the distinction is the point of the rewrite. A
 * <b>structural</b> rule matches a provider's own credential format - {@code ghp_} plus
 * 36 base62 characters is a GitHub token and essentially nothing else - so the prefix
 * <em>is</em> the evidence and no entropy heuristic is needed. A <b>heuristic</b> rule
 * matches "something that looks like an assignment to a variable called secret", which is
 * what upstream js-miner did for everything, and needs entropy and false-positive
 * filtering to be usable at all.
 *
 * @param id           stable identifier
 * @param displayName  shown in findings
 * @param regex        the pattern
 * @param flags        {@link com.ffffff.miner.core.RegexEngine} flags
 * @param valueGroup   capture group holding the credential itself
 * @param literals     substrings the pattern cannot match without; drives the prefilter
 * @param tier         structural or heuristic
 * @param severity     reported severity
 * @param confidence   reported confidence before entropy adjustment
 * @param validator    provider this can be checked against live, or empty
 */
public record SecretPattern(String id,
                            String displayName,
                            String regex,
                            int flags,
                            int valueGroup,
                            List<String> literals,
                            Tier tier,
                            Severity severity,
                            Confidence confidence,
                            String validator) {

    public enum Tier {
        /** Matches a provider's credential format. Prefix is the evidence. */
        STRUCTURAL,
        /** Matches a keyword near a value. Needs entropy and FP filtering. */
        HEURISTIC
    }

    public SecretPattern {
        literals = List.copyOf(literals);
    }

    public boolean isStructural() {
        return tier == Tier.STRUCTURAL;
    }

    public boolean canValidate() {
        return validator != null && !validator.isBlank();
    }

    static SecretPattern structural(String id, String displayName, String regex, int valueGroup,
                                    Severity severity, String validator, String... literals) {
        return new SecretPattern(id, displayName, regex, 0, valueGroup, List.of(literals),
                Tier.STRUCTURAL, severity, Confidence.FIRM, validator);
    }

    static SecretPattern heuristic(String id, String displayName, String regex, int flags,
                                   int valueGroup, String... literals) {
        return new SecretPattern(id, displayName, regex, flags, valueGroup, List.of(literals),
                Tier.HEURISTIC, Severity.MEDIUM, Confidence.TENTATIVE, "");
    }
}
