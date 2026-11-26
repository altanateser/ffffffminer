package com.ffffff.spidey.runner;

/**
 * Answers "is this URL in the tester's target scope?".
 *
 * <p>An interface so the runners can be exercised without Burp, but the production
 * implementation is Burp's own scope and nothing else - spidEy never keeps a scope of its own,
 * because two scopes that can disagree is how a request reaches a host nobody approved.
 */
@FunctionalInterface
public interface ScopeGate {

    boolean inScope(String url);
}
