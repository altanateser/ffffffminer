---
id: mass-assignment
name: Mass Assignment / Over-posting
version: 1
owasp: ["API3:2023", "API6:2023"]
match:
  all:
    - endpoint.state_changing: true
  any:
    - request.json_path_matches: '(?i)(^|\.)(role|roles|is_admin|isAdmin|admin|is_active|isActive|active|enabled|disabled|verified|is_verified|isVerified|status|state|permission|permissions|scope|scopes|group|groups|owner|owner_id|ownerId|user_id|userId|account_id|accountId|tenant_id|tenantId|org_id|orgId|balance|credit|credits|price|amount|discount|quota|plan|tier|level|approved|is_staff|isStaff|superuser|type)$'
    - request.param_matches: '(?i)^(role|is_admin|isadmin|admin|status|enabled|verified|owner|owner_id|user_id|balance|price|amount|discount|plan|tier|approved)$'
references:
  - https://portswigger.net/web-security/api-testing/server-side-parameter-pollution
checklist:
  - id: inject-privilege-field
    title: Add a privilege field the client never sends
    rationale: The characteristic failure: the handler binds the whole request body onto the
      model, so any column becomes writable.
    impact: 5
    effort: 1
    likelihood: 0.8
    where: "the JSON request body"
    expect: "The extra field sticks - fetch the object again and the role or flag has changed."
    payloads:
      - {name: role, value: "\"role\": \"admin\""}
      - {name: boolean flag, value: "\"is_admin\": true"}
      - {name: staff flag, value: "\"isStaff\": true"}
      - {name: verified, value: "\"verified\": true"}
      - {name: scope list, value: "\"scopes\": [\"admin\",\"write\"]"}
      - {name: nested, value: "\"user\": {\"role\": \"admin\"}"}
  - id: reassign-ownership
    title: Change who owns the object
    rationale: Writing owner_id or tenant_id moves an object across an authorization boundary
      without ever crossing one.
    impact: 5
    effort: 1
    likelihood: 0.6
    where: "the JSON request body"
    expect: "The object now belongs to the account you named."
    payloads:
      - {name: owner, value: "\"owner_id\": \"{victim}\""}
      - {name: tenant, value: "\"tenant_id\": \"{other}\""}
      - {name: user, value: "\"user_id\": \"{victim}\""}
  - id: write-server-controlled-value
    title: Write a value the server is supposed to compute
    rationale: Prices, balances and statuses that the client is not meant to send are the
      business-logic half of this bug.
    impact: 5
    effort: 1
    likelihood: 0.6
    where: "the JSON request body"
    expect: "Your value replaces the one the server should compute - price, balance, status or a timestamp."
    payloads:
      - {name: price, value: "\"price\": 0"}
      - {name: negative amount, value: "\"amount\": -1000"}
      - {name: balance, value: "\"balance\": 999999"}
      - {name: status jump, value: "\"status\": \"approved\""}
      - {name: discount, value: "\"discount\": 100"}
  - id: read-then-replay
    title: Take the GET response and PUT it back with edits
    rationale: The fastest way to discover writable fields: the read model usually names every
      column, and the write model usually accepts them.
    impact: 4
    effort: 1
    likelihood: 0.7
    where: "the JSON request body"
    expect: "Fields that are read-only in the UI change when the full object is sent back."
  - id: field-source-conflict
    title: Send the same field twice, in two places
    rationale: When a value appears in both the query string and the body, the framework that
      authorizes and the framework that persists often disagree about which one wins.
    impact: 4
    effort: 2
    likelihood: 0.3
    expect: "The value from the unexpected place wins - query over body, or the second copy over the first."
    payloads:
      - {name: query and body, value: "?role=user  body={\"role\":\"admin\"}"}
      - {name: duplicate json key, value: "{\"role\":\"user\",\"role\":\"admin\"}"}
---

You are analysing a **state-changing endpoint that accepts a structured body**.

1. **Which fields does the client legitimately send?** List them from the observed requests.
   Anything you propose adding must be a field the client did *not* send - that is the whole
   point of the test.
2. **What does the corresponding read look like?** If a GET on the same object is in the
   traffic, its response names the model's real fields. Fields present in the response but
   absent from the request are the highest-value candidates, because they exist server-side
   and are not expected as input.
3. **Which fields would actually cross a boundary?** Prefer ownership, role and money over
   cosmetic ones. Adding `"nickname"` proves nothing.

Propose concrete field names drawn from the traffic you were given, not a generic list.
