---
id: oauth-oidc
name: OAuth and OpenID Connect
version: 1
owasp: ["WSTG-ATHZ-05", "WSTG-ATHN-04"]
match:
  any:
    - request.has_param: redirect_uri,response_type,code_challenge
    - request.path_matches: '(?i)/(oauth2?|authorize|openid|connect/authorize|\.well-known/openid-configuration)(/|$|\?)'
references:
  - https://portswigger.net/web-security/oauth
checklist:
  - id: redirect-uri
    title: redirect_uri is not matched exactly
    rationale: The authorization code or token goes wherever redirect_uri points. Anything
      looser than an exact match against the registered value can send it to someone else.
    impact: 5
    effort: 1
    likelihood: 0.4
    payloads:
      - name: other host
        value: "https://example.org/callback"
        where: "query parameter redirect_uri on the authorize request"
        expect: "The server redirects to example.org with a code or token attached"
      - name: extra path
        value: "(append /../anything or a different path to the registered redirect_uri)"
        where: "query parameter redirect_uri"
        expect: "Accepted - the check is a prefix match"
      - name: lookalike host
        value: "(put the registered host as a subdomain of another domain, e.g. registered.host.example.org)"
        where: "query parameter redirect_uri"
        expect: "Accepted - the check only tests that the value starts with the registered host"
  - id: state
    title: The state parameter is missing or not checked
    rationale: state ties the response to the browser that started the flow. Without it an
      attacker can complete a login into their own account in the victim's browser.
    impact: 3
    effort: 1
    likelihood: 0.4
    payloads:
      - name: drop state
        value: "(remove the state parameter from the authorize request)"
        where: "the authorize request"
        expect: "The flow still completes"
      - name: foreign state
        value: "(finish the flow with a state value from a different session)"
        where: "the callback request"
        expect: "The client must reject it"
  - id: pkce
    title: PKCE is missing or not enforced
    rationale: For public clients - mobile and single-page apps - PKCE is what stops an
      intercepted code being exchanged by someone else.
    impact: 4
    effort: 2
    likelihood: 0.3
    payloads:
      - name: drop the challenge
        value: "(remove code_challenge and code_challenge_method)"
        where: "the authorize request"
        expect: "Authorization still succeeds, and the code exchanges without a code_verifier"
  - id: token-in-url
    title: Tokens travel in the URL
    rationale: The implicit flow puts the access token in the redirect URL, where history,
      logs and Referer headers can pick it up.
    impact: 3
    effort: 1
    likelihood: 0.3
    payloads:
      - name: implicit flow
        value: "token"
        where: "query parameter response_type"
        expect: "An access token in the redirect URL instead of a short-lived code"
  - id: scope
    title: Broader scope than the client should get
    rationale: If the server grants whatever scope is asked for, any client can become an
      admin client.
    impact: 4
    effort: 2
    likelihood: 0.3
    payloads:
      - name: extra scope
        value: "(add a broader scope such as admin or write to the scope parameter)"
        where: "query parameter scope"
        expect: "The issued token carries the extra scope"
---

You are analysing an **OAuth 2.0 or OpenID Connect flow**.

Say which part of the flow this request is - authorize, callback, token exchange or discovery -
and which client type it looks like (a public single-page or mobile client, or a confidential
server-side one). Quote the redirect_uri, response_type and whether state and code_challenge
appear. Prioritise redirect_uri handling: it is where these flows most often fail.
