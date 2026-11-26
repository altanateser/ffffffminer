---
id: auth-flows
name: Authentication Flows
version: 1
owasp: ["WSTG-ATHN-03", "WSTG-ATHN-09", "WSTG-IDNT-04", "WSTG-SESS-03"]
match:
  all:
    - request.method: POST
  any:
    - request.path_matches: '(?i)/(login|signin|sign-in|log-in|authenticate|session|sessions|password|forgot|reset|recover|mfa|2fa|otp|verify-code|register|signup|sign-up)(/|$|\?)'
    - request.has_param: password,passwd,pwd,otp,mfa_code,totp,reset_token
references:
  - https://portswigger.net/web-security/authentication
checklist:
  - id: attempt-limits
    title: Repeated wrong passwords are not slowed down
    rationale: Without a rate limit, lockout or challenge, password guessing and credential
      stuffing run at full speed.
    impact: 4
    effort: 2
    likelihood: 0.5
    payloads:
      - name: twenty wrong attempts
        value: "(send this login 20 times with a wrong password for your own test account)"
        where: "the login request, in Repeater or Intruder with a small fixed count"
        expect: "Every attempt answers the same, quickly - no 429, no lockout, no CAPTCHA"
        note: "Use only your own test account; a lockout on a real user is a denial of service."
  - id: user-enumeration
    title: Responses reveal which accounts exist
    rationale: A different answer for "no such user" and "wrong password" turns the login or
      reset form into a list of valid accounts.
    impact: 3
    effort: 1
    likelihood: 0.5
    payloads:
      - name: unknown account
        value: "(log in as an address that cannot exist, with any password)"
        where: "the user name or email field"
        expect: "Compare with a real account and a wrong password - a different message, status, length or response time means accounts can be told apart"
      - name: reset for unknown account
        value: "(request a password reset for an address that cannot exist)"
        where: "the forgot-password form"
        expect: "A different answer than for a real address"
  - id: session-rotation
    title: Session id survives login or logout
    rationale: If the session id does not change at login, one planted before login is still
      valid after it. If it still works after logout, logout does not end anything.
    impact: 4
    effort: 1
    likelihood: 0.4
    payloads:
      - name: compare across login
        value: "(note the session cookie before logging in, log in, compare)"
        where: "the session cookie, before and after the login response"
        expect: "The value must change at login; the same value means session fixation"
      - name: replay after logout
        value: "(log out, then replay an authenticated request with the old cookie)"
        where: "any logged-in request in Repeater"
        expect: "401 or a redirect to login; a 200 means logout does not end the session"
  - id: reset-token
    title: Password reset tokens can be reused or kept
    rationale: A reset link is a password in a URL. It must work once, for a short time, and
      only for the account it was issued to.
    impact: 5
    effort: 2
    likelihood: 0.4
    payloads:
      - name: use it twice
        value: "(complete a reset, then open the same link again)"
        where: "the reset link from the email"
        expect: "The second use must fail"
      - name: use it late
        value: "(open a reset link after an hour or more)"
        where: "the reset link from the email"
        expect: "An expired link must fail"
      - name: swap the account
        value: "(complete a reset with your token but another account's id or email in the form)"
        where: "the final reset request's account field"
        expect: "The change must apply to the token's account only, or fail"
  - id: mfa-bypass
    title: The second factor can be skipped or replayed
    rationale: MFA that is checked in one step and trusted afterwards can often be stepped
      around by asking for the next page directly.
    impact: 5
    effort: 2
    likelihood: 0.3
    payloads:
      - name: skip the step
        value: "(after the password step, request a logged-in page directly)"
        where: "any page that needs a full login"
        expect: "A redirect back to the MFA step; any logged-in content means it was skipped"
      - name: reuse a code
        value: "(submit the same one-time code twice)"
        where: "the MFA verification request"
        expect: "The second use must fail"
---

You are analysing an **authentication flow**: login, registration, password reset or MFA.

Say which flow this is, from the path and parameters. Then say which of the checks apply: a
login form needs attempt limits and enumeration checks; a reset flow needs token handling; an
MFA step needs the skip and replay checks. Note anything in the observed responses that already
answers a check - a 429 seen in history, a generic "if that account exists" message.
