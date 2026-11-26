---
id: cors
name: CORS Misconfiguration
version: 1
owasp: ["WSTG-CLNT-07", "API8:2023"]
match:
  # A CORS *policy* is the signal: a response that answers with Access-Control headers, or a
  # preflight. An Origin request header alone is not - browsers send one on every POST, and
  # matching it flagged every form on the site.
  any:
    - response.header: 'Access-Control-Allow-Origin'
    - response.header: 'Access-Control-Allow-Credentials'
    - request.header: 'Access-Control-Request-Method'
    - request.method: OPTIONS
references:
  - https://portswigger.net/web-security/cors
checklist:
  - id: origin-reflection
    title: The Origin header is reflected back
    rationale: Reflecting an arbitrary origin, with credentials allowed, hands every
      authenticated response to any site the victim visits.
    impact: 5
    effort: 1
    likelihood: 0.4
    expect: "Access-Control-Allow-Origin repeats the Origin you sent, together with Access-Control-Allow-Credentials: true."
    payloads:
      - {name: arbitrary origin, value: "Origin: https://spidey-probe.invalid"}
      - {name: attacker origin, value: "Origin: https://attacker.example"}
  - id: null-origin
    title: The null origin is trusted
    rationale: Any sandboxed iframe can produce a null origin, so trusting it trusts everyone.
    impact: 5
    effort: 1
    likelihood: 0.35
    expect: "Access-Control-Allow-Origin: null together with Access-Control-Allow-Credentials: true."
    payloads:
      - {name: null origin, value: "Origin: null"}
  - id: prefix-suffix-match
    title: The origin check is a substring comparison
    rationale: Allow-lists written with startsWith or endsWith are bypassed by registering a
      domain that satisfies them.
    impact: 5
    effort: 1
    likelihood: 0.35
    expect: "The look-alike origin is echoed back in Access-Control-Allow-Origin."
    payloads:
      - {name: suffix bypass, value: "Origin: https://evil-target.com"}
      - {name: prefix bypass, value: "Origin: https://target.com.evil.net"}
      - {name: subdomain, value: "Origin: https://anything.target.com"}
      - {name: port confusion, value: "Origin: https://target.com:1337"}
  - id: insecure-scheme
    title: An http origin is trusted by an https site
    rationale: Downgrades the whole protection to whatever a network attacker can inject.
    impact: 4
    effort: 1
    likelihood: 0.3
    expect: "An http:// origin is echoed back with credentials allowed."
    payloads:
      - {name: plaintext origin, value: "Origin: http://target.com"}
  - id: wildcard-with-credentials
    title: Wildcard origin combined with credentials
    impact: 3
    effort: 1
    likelihood: 0.3
    expect: "Access-Control-Allow-Origin: * alongside credentials, or a wildcard on a response carrying private data."
  - id: preflight-permissive
    title: Preflight allows dangerous methods or headers
    impact: 3
    effort: 1
    likelihood: 0.4
    expect: "The OPTIONS answer allows methods or headers such as PUT, DELETE or Authorization from any origin."
    payloads:
      - {name: probe methods, value: "(send an OPTIONS request with Origin: https://attacker.example and Access-Control-Request-Method: DELETE)"}
      - {name: probe headers, value: "(send an OPTIONS request with Origin: https://attacker.example and Access-Control-Request-Headers: authorization,x-custom)"}
---

You are analysing **cross-origin resource sharing** on this endpoint.

The finding is only real if all three hold, so check them in order and say which fail:

1. **Is the origin reflected, or is it a fixed allow-list?** A static
   `Access-Control-Allow-Origin` naming one site is fine. Reflection of whatever was sent is
   the flaw.
2. **Are credentials allowed?** Without `Access-Control-Allow-Credentials: true`, a reflected
   origin only exposes what an unauthenticated request could already fetch. Say so plainly
   rather than reporting a critical issue.
3. **Is there anything worth stealing?** A permissive CORS policy on a public, static,
   unauthenticated response is not a vulnerability. Look at what this endpoint actually
   returns.

Quote the exact `Access-Control-*` headers observed. If none were observed, say the policy is
unknown and that the reflection test has not been performed.
