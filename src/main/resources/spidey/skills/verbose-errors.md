---
id: verbose-errors
name: Verbose Errors and Stack Traces
version: 1
owasp: ["WSTG-ERRH-01", "WSTG-ERRH-02"]
match:
  all:
    - endpoint.is_static: false
  any:
    - response.body_matches: '(?i)(traceback \(most recent call last\)|\bat [a-z0-9_$.]+\([a-z0-9_]+\.java:[0-9]+\)|exception in thread "|system\.[a-z.]*exception:|ora-[0-9]{5}:|sqlstate\[|you have an error in your sql syntax|whitelabel error page|<b>(fatal error|warning|parse error)</b>:|werkzeug debugger|django\.core\.|actioncontroller::|pg::[a-z]*error|at [a-z0-9_$.<>]+ \(/[^)]*\.js:[0-9]+:[0-9]+\))'
  none:
    # A served script or a documentation page can contain these words without being an error.
    - response.content_type: "javascript"
references:
  - https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/08-Testing_for_Error_Handling/01-Testing_For_Improper_Error_Handling
checklist:
  - id: error-detail
    title: The response leaks internal error detail
    rationale: Stack traces, file paths, framework names and database errors tell an attacker
      exactly what is running and where - and a database error often shows the query itself.
    impact: 2
    effort: 1
    likelihood: 0.9
    payloads:
      - name: read the error
        value: "(open the response and find the trace or error text)"
        where: "the response body flagged in the evidence"
        expect: "File paths, class or module names, versions, or a query fragment"
  - id: provoke-errors
    title: Provoke errors deliberately to map the stack
    rationale: If one error leaks, others will. Malformed input on each parameter shows which
      handlers fail open and what they reveal.
    impact: 2
    effort: 2
    likelihood: 0.6
    payloads:
      - name: wrong type
        value: "notanumber"
        where: "a parameter that normally carries a number or id"
        expect: "A trace or framework error page instead of a clean 400"
      - name: broken JSON
        value: '{"a":'
        where: "the JSON request body"
        expect: "A parser error naming the library or line"
      - name: very long value
        value: "(send 5000 characters in one parameter)"
        where: "any text parameter"
        expect: "A length or buffer error with internal detail"
      - name: unexpected method
        value: "(resend the request with a method it does not expect, such as PATCH)"
        where: "the request line"
        expect: "A routing error page instead of 405"
---

You are analysing a **response containing an error trace or internal error message**.

Quote the exact line that leaked and say what it reveals: language and framework, file paths,
library versions, or a database query. A database error that shows the query is worth more
attention than a generic framework page, because it tells the tester how input reaches the
database. Do not guess at vulnerabilities the error does not show.
