---
id: missing-hsts
name: Missing HSTS
version: 1
owasp: ["WSTG-CONF-07"]
match:
  all:
    - response.content_type: "text/html"
  none:
    - response.header: "Strict-Transport-Security"
    - endpoint.host_matches: '^(localhost|127\.0\.0\.1)$'
    # An error page missing a header says nothing about the site's posture, and a 404 from a
    # CDN edge is not the application answering at all.
    - response.status: 4xx
    - response.status: 5xx
references:
  - https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security
checklist:
  - id: no-hsts
    title: No Strict-Transport-Security header
    rationale: Without HSTS the first request of a session can be made over plaintext and
      stripped, which is the whole attack HTTPS was meant to end.
    impact: 3
    effort: 1
    likelihood: 0.9
    expect: "No Strict-Transport-Security on HTTPS responses, and the site answers or redirects over http://."
    payloads:
      - {name: check redirect, value: "http://{host}/  (does it redirect, and is the redirect itself trusted?)"}
      - {name: check subdomains, value: "includeSubDomains missing leaves sibling hosts exposed"}
---

You are analysing a page served without **HSTS**.

Say whether it matters here. A site behind a CDN that redirects HTTP to HTTPS is much less
exposed than one that answers on both. Check the observed traffic for any plaintext request or
any redirect chain, and note whether the site is preloaded. If every observed request was
already HTTPS and no plaintext endpoint appears, this is hardening advice, not a finding.
