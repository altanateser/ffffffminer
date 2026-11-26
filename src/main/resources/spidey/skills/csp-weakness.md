---
id: csp-weakness
name: Weak Content-Security-Policy
version: 1
owasp: ["WSTG-CLNT-12"]
match:
  all:
    - response.content_type: "text/html"
  any:
    - response.header: "Content-Security-Policy: (?i)unsafe-inline"
    - response.header: "Content-Security-Policy: (?i)unsafe-eval"
    - response.header: "Content-Security-Policy: (?i)script-src[^;]*\\*"
    - response.header: "Content-Security-Policy: (?i)default-src[^;]*\\*"
    - response.header: "Content-Security-Policy-Report-Only"
references:
  - https://portswigger.net/web-security/cross-site-scripting/content-security-policy
checklist:
  - id: unsafe-inline-script
    when:
      any:
        - response.header: "Content-Security-Policy: (?i)unsafe-inline"
    title: script-src permits unsafe-inline
    rationale: A CSP that allows inline script does not stop reflected or stored XSS. It still
      constrains where external script may come from, but the injection class it is usually
      deployed against passes straight through it.
    impact: 3
    effort: 1
    likelihood: 0.85
    expect: "An inline script or event handler runs on the page despite the policy."
    payloads:
      - {name: inline handler, value: "<img src=x onerror=alert(document.domain)>"}
      - {name: inline script, value: "<script>alert(document.domain)</script>"}
  - id: unsafe-eval
    when:
      any:
        - response.header: "Content-Security-Policy: (?i)unsafe-eval"
    title: script-src permits unsafe-eval
    rationale: Turns a DOM sink reachable through eval, Function or setTimeout-with-string
      into execution.
    impact: 3
    effort: 2
    likelihood: 0.4
    expect: "eval or new Function runs in the page's context."
  - id: wildcard-source
    when:
      any:
        - response.header: "Content-Security-Policy: (?i)(script|default|object|frame)-src[^;]*\\*"
    title: A fetch directive uses a wildcard
    rationale: A wildcard source means any host can supply that resource type, which removes
      most of the value of having the directive.
    impact: 3
    effort: 1
    likelihood: 0.4
    expect: "A script or frame loads from a host the wildcard lets in."
  - id: report-only
    when:
      all:
        - response.header: "Content-Security-Policy-Report-Only"
      none:
        - response.header: "Content-Security-Policy"
    title: Policy is Report-Only and therefore not enforced
    rationale: Report-Only looks like a policy in a header scan and blocks nothing.
    impact: 3
    effort: 1
    likelihood: 0.5
    expect: "Violations are only reported - the blocked content still loads."
  - id: allowlisted-host-bypass
    when:
      any:
        - response.header: "Content-Security-Policy: (?i)script-src[^;]*https://"
    title: An allow-listed host serves a bypass
    rationale: CDNs and tag managers commonly host JSONP endpoints or framework builds that
      turn an allow-listed origin into arbitrary script execution.
    impact: 4
    effort: 2
    likelihood: 0.35
    expect: "A script served from the allow-listed host, such as a JSONP endpoint or an old library, runs on the page."
---

You are analysing a **Content-Security-Policy** that is present but weakened.

Read the actual policy from the response header and work from its real directives:

1. **Which directive is weak, and does it matter here?** `unsafe-inline` on `style-src` is a
   very different finding from `unsafe-inline` on `script-src`. Name the directive.
2. **What is allow-listed?** List the third-party hosts the policy trusts for script. Those
   are the bypass candidates - a tag manager or a CDN that serves a JSONP endpoint or an
   Angular build defeats the whole policy.
3. **Is there anywhere to inject?** A weak CSP is only exploitable if the application reflects
   input. If nothing in the observed traffic takes user input, say so and rank this as
   hardening rather than a vulnerability.

Quote the policy verbatim. Do not report a directive the header does not contain.
