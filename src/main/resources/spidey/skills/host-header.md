---
id: host-header
name: Host Header Handling
version: 1
owasp: ["WSTG-INPV-17"]
match:
  all:
    - endpoint.is_static: false
  any:
    # Where a server builds absolute links from the request: password resets and invitations
    # above all.
    - request.path_matches: '(?i)/(forgot|reset|recover|password|invite|invitation|verify|confirm|activate|magic-link)'
    - response.header: 'Location: (?i)^https?://'
references:
  - https://portswigger.net/web-security/host-header
checklist:
  - id: reset-poisoning
    title: Emailed links are built from the Host header
    rationale: If the reset or invite link uses whatever Host the request carried, a request
      with a forged Host sends the victim's token to that host when they click it.
    impact: 5
    effort: 2
    likelihood: 0.3
    payloads:
      - name: forged Host
        value: "(request a reset for your own account with Host: example.org, sent to the real server)"
        where: "the Host header of the reset request; keep Repeater's target the real server"
        expect: "The emailed link points at example.org"
      - name: forwarded host
        value: "(add X-Forwarded-Host: example.org to the reset request)"
        where: "an added X-Forwarded-Host header"
        expect: "The emailed link points at example.org"
  - id: forged-absolute-urls
    title: Redirects and links follow a forged host
    rationale: The same mistake shows up in redirects and absolute links in pages. On its own
      it is minor; behind a cache it is not.
    impact: 3
    effort: 1
    likelihood: 0.4
    payloads:
      - name: forwarded host
        value: "(add X-Forwarded-Host: example.org)"
        where: "an added X-Forwarded-Host header"
        expect: "Location or links in the response use example.org"
  - id: cache-poisoning
    title: A cache keeps the poisoned response
    rationale: If a cache stores a response built from a forged host header, every visitor
      gets it.
    impact: 4
    effort: 3
    likelihood: 0.2
    payloads:
      - name: cache buster
        value: "(add ?cb=spidey123 to the URL, then send with X-Forwarded-Host: example.org)"
        where: "the query string, so only your own test URL can be affected"
        expect: "A later request to the same busted URL without the header still shows example.org"
        note: "Always use a cache buster: poisoning the real URL would affect real users."
---

You are analysing an endpoint where the server may build **absolute URLs from the request's
Host header**.

Say whether this is a password reset, invitation or verification flow (the high-impact case)
or a redirect with an absolute Location. Quote the Location header if one was observed and
whether it repeats the request's host. Mention any caching headers seen on the response.
