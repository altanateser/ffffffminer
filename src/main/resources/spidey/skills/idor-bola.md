---
id: idor-bola
name: IDOR / Broken Object Level Authorization
version: 1
owasp: ["API1:2023", "WSTG-ATHZ-04"]
match:
  all:
    - endpoint.is_static: false
  any:
    - endpoint.object_reference: true
    - request.param_matches: '(?i)^(id|uid|uuid|gid|pid|oid|.*_id|.*Id|user|userid|account|accountid|customer|order|orderid|invoice|doc|docid|file|fileid|record|ref|key|owner|tenant|org|orgid|profile|member|group)$'
    - request.json_path_matches: '(?i)(^|\.)(id|user_id|userId|account_id|accountId|owner_id|ownerId|tenant_id|tenantId|org_id|orgId|customer_id|order_id)$'
references:
  - https://portswigger.net/web-security/access-control/idor
checklist:
  - id: horizontal-swap
    title: Swap the object reference for another user's
    rationale: The single most common access-control failure. The endpoint authenticates the
      caller and then never checks that the object belongs to them.
    impact: 5
    effort: 1
    likelihood: 0.7
    expect: "A 2xx carrying another user's object where you expected 401, 403 or 404."
    payloads:
      - {name: adjacent id, value: "id+1"}
      - {name: adjacent id, value: "id-1"}
      - {name: low id, value: "1"}
      - {name: zero, value: "0"}
      - {name: negative, value: "-1"}
      - {name: other tenant uuid, value: "00000000-0000-0000-0000-000000000001"}
  - id: unauthenticated-access
    title: Reach the object with no credentials at all
    rationale: Cheapest possible test, and it separates "no authorization" from "wrong
      authorization".
    impact: 5
    effort: 1
    likelihood: 0.5
    expect: "The object comes back with the Cookie or Authorization header removed."
    payloads:
      - {name: drop Authorization, value: "(remove Authorization header)"}
      - {name: drop Cookie, value: "(remove Cookie header)"}
  - id: id-in-two-places
    title: Object id present in both the path and the body or token
    rationale: When an id appears twice, servers commonly authorize against one copy and act
      on the other.
    impact: 5
    effort: 1
    likelihood: 0.4
    expect: "The action lands on the id the server did not check - the other user's object is read or changed."
    payloads:
      - {name: mismatch path and body, value: "path=/users/{victim} body={\"id\":\"{self}\"}"}
      - {name: array of ids, value: "{\"id\":[\"{self}\",\"{victim}\"]}"}
      - {name: duplicated param, value: "?id={self}&id={victim}"}
  - id: reference-enumeration
    title: Object references are guessable or enumerable
    rationale: A sequential id makes exploitation trivial; a UUID that appears in another
      response makes it merely easy.
    impact: 3
    effort: 2
    likelihood: 0.5
    expect: "Sequential ids, or ids from one response accepted elsewhere - other users' objects can be listed."
  - id: method-swap
    title: Read is authorized but write is not, or vice versa
    rationale: Authorization is often attached to the handler rather than the object, so
      changing the verb changes the check.
    impact: 5
    effort: 1
    likelihood: 0.4
    expect: "A PUT, PATCH or DELETE on the object succeeds where GET is protected, or the reverse."
    payloads:
      - {name: try PUT, value: "PUT"}
      - {name: try DELETE, value: "DELETE"}
      - {name: try PATCH, value: "PATCH"}
  - id: tenant-hop
    title: Cross the tenant boundary
    rationale: In multi-tenant applications the tenant id is frequently taken from the request
      rather than from the session.
    impact: 5
    effort: 2
    likelihood: 0.3
    expect: "Data belonging to the other tenant comes back."
    payloads:
      - {name: alternate tenant header, value: "X-Tenant-Id: {other}", note: "Replace {other} with another tenant's id."}
      - {name: alternate org in path, value: "/orgs/{other}/..."}
---

You are analysing an endpoint that **names a specific object**.

Be concrete and be sceptical:

1. **Which reference is caller-controlled?** Name the exact path segment or parameter. If the
   only identifier is derived from the session, there is no IDOR here - say so.
2. **Is the reference guessable?** Sequential integers are exploitable on their own. A UUID
   is only exploitable if it leaks somewhere - a listing endpoint, a search result, an
   error message. Look for that leak in the other endpoints supplied to you.
3. **Is there evidence authorization exists at all?** A 403 anywhere on this endpoint means a
   check runs and you are testing its correctness. Only 200s everywhere means you may be
   testing its absence, which is a different and stronger finding.

Do not report IDOR on an endpoint whose identifier is a static route name. If every observed
response was 401, note that the endpoint was never reached successfully and the test is
unverified.
