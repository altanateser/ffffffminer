---
id: open-redirect
name: Open Redirect
version: 1
owasp: ["WSTG-CLNT-04"]
match:
  any:
    # Observed: a redirect's Location is a parameter's value.
    - response.redirect_follows_param: true
    # Named like a destination. url, callback and redirect_uri are left to the SSRF and OAuth
    # skills, where those names usually belong.
    - request.param_matches: '(?i)^(next|returnto|return_to|returnurl|return_url|redirect|redirect_to|redirecturl|redir|continue|dest|destination|goto|forward|success_url|cancel_url|back)$'
references:
  - https://portswigger.net/kb/issues/00500100_open-redirection-reflected
checklist:
  - id: external-destination
    title: Send the browser to a host you choose
    rationale: A trusted domain that forwards to any address makes phishing links look
      genuine, and in login and OAuth flows it can hand a token to the wrong site.
    impact: 3
    effort: 1
    likelihood: 0.5
    payloads:
      - name: absolute URL
        value: "https://example.org/"
        where: "the parameter that sets the destination"
        expect: "A 3xx with Location: https://example.org/"
      - name: protocol-relative
        value: "//example.org/"
        where: "the parameter that sets the destination"
        expect: "Location: //example.org/ - the browser goes off-site"
      - name: backslash
        value: '/\example.org/'
        where: "the parameter that sets the destination"
        expect: 'Browsers read /\ as // - an off-site redirect that a check for a leading / misses'
  - id: allowlist-bypass
    title: Get past a domain allowlist
    rationale: Redirect checks are often a string comparison - starts with, contains, ends with -
      and each has a matching way around it.
    impact: 3
    effort: 2
    likelihood: 0.4
    payloads:
      - name: lookalike subdomain
        value: "https://{host}.example.org/"
        where: "the parameter that sets the destination"
        expect: "Accepted - the check only tested that the value starts with your host"
        note: "Replace {host} with the site's own host name."
      - name: credentials trick
        value: "https://{host}@example.org/"
        where: "the parameter that sets the destination"
        expect: "Accepted - everything before @ is a user name, the real host is example.org"
        note: "Replace {host} with the site's own host name."
      - name: host in the query
        value: "https://example.org/?{host}"
        where: "the parameter that sets the destination"
        expect: "Accepted - the check only tested that your host appears somewhere"
        note: "Replace {host} with the site's own host name."
  - id: chain
    title: Chain it into something worse
    rationale: On its own a redirect is moderate. In an OAuth or login flow that passes a code or
      token along, it becomes account takeover.
    impact: 4
    effort: 3
    likelihood: 0.3
---

You are analysing a **parameter that decides where the browser is sent**.

Name the parameter and, if a redirect was observed, quote the Location header. Say whether it
sits in a login, logout or OAuth flow - that is what decides whether it is phishing material or
a path to a stolen token.
