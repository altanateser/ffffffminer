---
id: missing-nosniff
name: Missing X-Content-Type-Options
version: 1
owasp: ["WSTG-CONF-14"]
match:
  all:
    - endpoint.authenticated: true
    - response.status: 2xx
  any:
    - response.content_type: "text/html"
    - response.content_type: "application/json"
  none:
    - response.header: 'X-Content-Type-Options: (?i)nosniff'
    - endpoint.is_static: true
references:
  - https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options
checklist:
  - id: no-nosniff
    title: Responses can be MIME-sniffed
    rationale: Without nosniff a browser may treat a response as a different type than
      declared - which turns an uploaded or reflected file into script in the wrong place.
    impact: 1
    effort: 1
    likelihood: 0.6
    payloads:
      - name: check the header
        value: "(look for X-Content-Type-Options: nosniff)"
        where: "the response headers"
        expect: "The header is absent"
---

You are analysing a **response without X-Content-Type-Options: nosniff**.

This is hardening advice on its own. It becomes relevant where users can upload files or where
responses echo input: say whether the observed traffic shows either.
