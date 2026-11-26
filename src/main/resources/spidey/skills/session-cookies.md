---
id: session-cookies
name: Session Cookie Attributes
version: 1
owasp: ["WSTG-SESS-02"]
match:
  any:
    - response.cookie_missing: Secure
    - response.cookie_missing: HttpOnly
    - response.cookie_missing: SameSite
references:
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/06-Session_Management_Testing/02-Testing_for_Cookies_Attributes
checklist:
  - id: no-secure-flag
    when:
      # Only over TLS: on a plaintext site the missing flag is the least of its problems.
      all:
        - endpoint.tls: true
        - response.cookie_missing: Secure
    title: Session cookie can travel over plain HTTP
    rationale: Without Secure, any plaintext request to the host - a typed http:// link, a
      downgrade on hostile Wi-Fi - carries the session in the clear.
    impact: 3
    effort: 1
    likelihood: 0.8
    payloads:
      - name: confirm the attribute
        value: "(read the Set-Cookie header on the login response)"
        where: "the response that sets the session cookie"
        expect: "Secure is absent from the session cookie's attributes"
      - name: plaintext request
        value: "(request http://{host}/ in the browser while logged in)"
        where: "a browser session with the cookie set"
        expect: "The cookie is sent on the http:// request (visible in Proxy history)"
  - id: no-httponly-flag
    when:
      all:
        - response.cookie_missing: HttpOnly
    title: Session cookie is readable from JavaScript
    rationale: Without HttpOnly, any script running on the page - including one injected
      through an XSS bug - can read the session and send it elsewhere.
    impact: 3
    effort: 1
    likelihood: 0.7
    payloads:
      - name: confirm the attribute
        value: "(read the Set-Cookie header on the login response)"
        where: "the response that sets the session cookie"
        expect: "HttpOnly is absent from the session cookie's attributes"
      - name: read it from the console
        value: "document.cookie"
        where: "the browser's developer console, on the logged-in site"
        expect: "The session cookie's value is printed"
  - id: no-samesite
    when:
      all:
        - response.cookie_missing: SameSite
    title: Session cookie relies on the browser's SameSite default
    rationale: Modern browsers treat a cookie without SameSite as Lax, but not all clients do,
      and Lax still sends the cookie on top-level GET navigations - which matters wherever a GET
      changes state.
    impact: 2
    effort: 1
    likelihood: 0.6
    payloads:
      - name: confirm the attribute
        value: "(read the Set-Cookie header on the login response)"
        where: "the response that sets the session cookie"
        expect: "SameSite is absent, so the cookie depends on each browser's default"
      - name: cross-site GET
        value: "(open a state-changing GET endpoint from a link on another origin)"
        where: "a link on a page you host, pointing at a GET that changes something"
        expect: "The action happens with your session - a CSRF the default does not stop"
---

You are analysing a **session cookie set without one or more of Secure, HttpOnly and
SameSite**.

Name the cookie and quote the Set-Cookie line. For a missing Secure flag, say whether the host
also answers on plain HTTP or lacks HSTS. For HttpOnly, check whether the application reads the
cookie from JavaScript on purpose, and rate it higher if pages reflect input into HTML. For
SameSite, look for GET requests that change state; without them it is hardening advice.
