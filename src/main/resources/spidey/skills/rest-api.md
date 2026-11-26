---
id: rest-api
name: REST / JSON API
version: 1
owasp: ["API3:2023", "API5:2023", "API9:2023"]
match:
  all:
    - endpoint.is_static: false
  any:
    - request.path_matches: '(?i)/(api|rest|graph|service|services|gateway)(/|$)'
    - request.path_matches: '(?i)/v[0-9]+(\.[0-9]+)?(/|$)'
    - request.content_type: "application/json"
    - response.content_type: "application/json"
    - request.header: 'Accept: (?i)application/json'
references:
  - https://owasp.org/API-Security/editions/2023/en/0x11-t10/
checklist:
  - id: version-drift
    title: Older API versions still reachable
    rationale: v1 rarely gets the fix that v2 got. It is also rarely monitored.
    impact: 4
    effort: 1
    likelihood: 0.35
    expect: "An older version answers 2xx without checks the current version has."
    payloads:
      - {name: previous version, value: "/v1/"}
      - {name: unversioned, value: "(remove the version segment)"}
      - {name: next version, value: "/v3/"}
      - {name: beta, value: "/v2beta/"}
      - {name: internal, value: "/internal/"}
  - id: method-tampering
    title: Undocumented methods accepted
    rationale: Routing frameworks frequently attach one handler to every verb, and
      authorization is attached to the handler.
    impact: 4
    effort: 1
    likelihood: 0.4
    expect: "A method other than the observed one answers 2xx, or changes data, without the authorization the observed one needs."
    payloads:
      - {name: options, value: "(resend the request with the OPTIONS method)"}
      - {name: put, value: "(resend the request with the PUT method and the same body)", destructive: true}
      - {name: patch, value: "(resend the request with the PATCH method and the same body)", destructive: true}
      - {name: delete, value: "(resend the request with the DELETE method, on an object you own)", destructive: true}
      - {name: override header, value: "X-HTTP-Method-Override: DELETE", destructive: true, note: "Can delete the object: run it only against an object you own."}
      - {name: override param, value: "(add _method=DELETE to the query string or form body)", destructive: true}
  - id: excessive-data-exposure
    title: The response returns more than the client displays
    rationale: Filtering in the front end is not filtering. Password hashes, internal ids and
      other users' fields routinely ride along.
    impact: 4
    effort: 1
    likelihood: 0.6
    expect: "Fields in the JSON that the UI never shows - emails, hashes, internal ids, roles."
  - id: pagination-abuse
    title: Page size or offset is unbounded
    impact: 3
    effort: 1
    likelihood: 0.4
    expect: "A huge page size or offset is honoured - a very large or very slow response."
    payloads:
      - {name: huge limit, value: "?limit=100000"}
      - {name: negative limit, value: "?limit=-1"}
      - {name: zero, value: "?per_page=0"}
      - {name: deep offset, value: "?offset=999999999"}
  - id: filter-and-sort-injection
    title: Filter, sort and field-selection parameters reach the query layer
    rationale: These parameters are usually interpolated rather than bound, because they name
      columns rather than carry values.
    impact: 5
    effort: 2
    likelihood: 0.35
    expect: "An error, or a change in ordering, when a sort or filter value carries query syntax; or filtering on a field you should not see works."
    payloads:
      - {name: column probe, value: "?sort=password"}
      - {name: sql in order by, value: "?sort=id,(select 1)"}
      - {name: field selection, value: "?fields=*"}
      - {name: mongo operator, value: "?filter[$ne]="}
  - id: content-type-confusion
    title: The endpoint parses a body format it does not advertise
    rationale: An API that also accepts XML has an XXE surface nobody documented.
    impact: 4
    effort: 2
    likelihood: 0.3
    expect: "The body is parsed in a format the endpoint does not advertise - XML, form or YAML."
    payloads:
      - {name: xml body, value: "Content-Type: application/xml"}
      - {name: form body, value: "Content-Type: application/x-www-form-urlencoded"}
      - {name: yaml body, value: "Content-Type: application/x-yaml"}
---

You are analysing a **REST/JSON API endpoint**.

Ground everything in the observed request and response:

1. **What does the response actually contain?** Name fields that look internal or belong to
   another user - `password_hash`, `internal_id`, `is_admin`, `email` on a public profile.
   Excessive data exposure is visible directly in the traffic and needs no probing, so it is
   the highest-confidence finding available here.
2. **Which parameters name columns rather than carry values?** `sort`, `order_by`, `fields`,
   `filter`, `expand`. These are interpolated far more often than they are bound.
3. **Is there a version segment?** If so, the older version is worth a request. Say which
   versions you saw.

Do not propose injection payloads for a parameter that only ever carried an opaque id. Prefer
findings you can evidence from the response body you were given.
