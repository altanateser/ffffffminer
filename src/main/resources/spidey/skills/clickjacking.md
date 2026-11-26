---
id: clickjacking
name: Clickjacking
version: 1
owasp: ["WSTG-CLNT-09"]
match:
  all:
    # Framing matters where the page acts with the user's session.
    - endpoint.authenticated: true
    - response.content_type: "text/html"
    - response.status: 2xx
  none:
    - response.header: "X-Frame-Options"
    - response.header: 'Content-Security-Policy: (?i)frame-ancestors'
    - endpoint.is_static: true
references:
  - https://portswigger.net/web-security/clickjacking
checklist:
  - id: frameable-page
    title: Logged-in page can be framed by another site
    rationale: With neither X-Frame-Options nor a frame-ancestors policy, another site can load
      this page invisibly and line a click of the user's up with a button on it.
    impact: 3
    effort: 1
    likelihood: 0.6
    payloads:
      - name: frame it
        value: '<iframe src="{url}" width="900" height="600"></iframe>'
        where: "a local HTML file opened in the browser where you are logged in"
        expect: "The page renders inside the frame, logged in. A protected page shows a blank or refused frame"
        note: "Replace {url} with this page's full URL."
      - name: check the headers
        value: "(look for X-Frame-Options and Content-Security-Policy frame-ancestors)"
        where: "the page's response headers"
        expect: "Neither is present, or frame-ancestors allows any origin"
---

You are analysing a **logged-in HTML page with no framing protection**.

Say whether the page has an action worth hijacking - a button that changes settings, transfers
something, or grants access. A read-only page that can be framed is a weak finding; a page with
a one-click destructive action is a real one.
