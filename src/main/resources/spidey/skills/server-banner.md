---
id: server-banner
name: Server and Framework Disclosure
version: 1
owasp: ["WSTG-INFO-02", "WSTG-INFO-08"]
match:
  any:
    - response.header: "X-Powered-By"
    - response.header: "X-AspNet-Version"
    - response.header: "X-AspNetMvc-Version"
    - response.header: "X-Generator"
    - response.header: "X-Drupal-Cache"
    - response.header: 'Server: (?i)(apache|nginx|iis|tomcat|jetty|gunicorn|express|kestrel)/[0-9]'
references:
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server
checklist:
  - id: version-in-banner
    title: Server or framework version is advertised
    rationale: A precise version turns vulnerability research into a lookup. Rarely a finding
      on its own; consistently the first line of somebody else's exploit chain.
    impact: 2
    effort: 1
    likelihood: 0.9
    expect: "An exact version number in Server, X-Powered-By or a similar header."
  - id: stack-fingerprint
    title: Confirm the stack, then check it for known issues
    rationale: The banner is a claim. Confirming it against behaviour - error pages, header
      ordering, default paths - is what makes the next test worth running.
    impact: 2
    effort: 2
    likelihood: 0.5
    expect: "Error pages, default paths or header order that confirm the claimed stack."
---

You are analysing **version disclosure in response headers**.

Report the exact header and value observed. Then say what it enables: a specific version with
known issues is worth following up, a bare product name is not. Do not name CVEs - you do not
have reliable recall for them and a wrong identifier is worse than none. Say what to look up,
not what will be found.
