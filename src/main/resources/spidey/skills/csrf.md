---
id: csrf
name: Cross-Site Request Forgery
version: 1
owasp: ["WSTG-SESS-05"]
match:
  all:
    - endpoint.state_changing: true
    - endpoint.authenticated: true
  none:
    - request.param_matches: '(?i)(csrf|xsrf|authenticity_token|__requestverificationtoken|_token|nonce)'
    - request.header: '(?i)^(X-CSRF-Token|X-XSRF-Token|X-CSRFToken|X-Requested-With|RequestVerificationToken)$'
    - request.json_path_matches: '(?i)(csrf|xsrf|_token|authenticity_token)'
references:
  - https://portswigger.net/web-security/csrf
checklist:
  - id: no-token-present
    title: State-changing request carries no anti-CSRF token
    rationale: No token was observed anywhere on this request. Either the protection is
      SameSite alone, or there is none.
    impact: 4
    effort: 1
    likelihood: 0.7
    expect: "The same request sent from a page on another origin, with the victim's cookie, changes state."
    payloads:
      - {name: cross-site form, value: "<form method=\"POST\" action=\"{url}\"><input name=\"{param}\" value=\"{value}\"></form><script>document.forms[0].submit()</script>"}
  - id: samesite-reliance
    title: Protection depends entirely on the SameSite cookie default
    rationale: Lax is not a defence for GET-triggerable actions, and it does not apply to
      top-level POSTs in every browser generation you have to care about.
    impact: 3
    effort: 1
    likelihood: 0.6
    expect: "The change succeeds from a top-level cross-site navigation, or in a browser without the Lax default."
    payloads:
      - {name: method downgrade, value: "(retry the action as GET)"}
  - id: content-type-downgrade
    title: JSON endpoint also accepts a simple content type
    rationale: A JSON API is protected by the preflight it forces. Accepting form encoding
      removes the preflight and with it the protection.
    impact: 4
    effort: 1
    likelihood: 0.5
    where: "the request's Content-Type header; the body stays as observed"
    expect: "The server accepts the body sent as text/plain or as a form - content types a cross-site form can send without a preflight."
    payloads:
      - {name: form encoded, value: "Content-Type: application/x-www-form-urlencoded"}
      - {name: text plain, value: "Content-Type: text/plain"}
      - {name: multipart, value: "Content-Type: multipart/form-data"}
  - id: token-not-validated
    title: A token is required but not actually checked
    rationale: Present-but-unchecked is as common as absent, and looks identical from outside
      until you tamper with it.
    impact: 4
    effort: 1
    likelihood: 0.3
    expect: "The request succeeds with the token removed, emptied, or taken from another session."
    payloads:
      - {name: delete the token, value: "(remove the token parameter entirely)"}
      - {name: empty token, value: "(send an empty value)"}
      - {name: another user's token, value: "(use a token issued to a different session)"}
      - {name: altered token, value: "(change one character)"}
---

You are analysing a **state-changing, authenticated request that shows no anti-CSRF token**.

Be careful here, because the absence of a token is not by itself the finding:

1. **Is the session carried by a cookie?** If authentication is a `Authorization: Bearer`
   header that the browser will not attach automatically, cross-site requests are not
   authenticated and there is no CSRF. Check which credential this request actually used and
   say so - this single check eliminates most false positives on modern APIs.
2. **Would a cross-site request survive the content type?** A JSON body forces a preflight,
   which is a real, if accidental, defence. That makes "does it also accept form encoding"
   the decisive test rather than a footnote.
3. **What does the action do?** Rank by consequence: changing an email or a password beats
   toggling a preference.

If the observed request authenticates with a bearer token rather than a cookie, return an
empty list and state that CSRF does not apply.
