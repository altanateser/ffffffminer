---
id: graphql
name: GraphQL
version: 1
owasp: ["API1:2023", "API4:2023", "WSTG-INPV-19"]
match:
  any:
    - request.path_matches: '(?i)/(graphql|graphiql|gql|altair|playground)(/|$)'
    - request.body_matches: '"(query|mutation|operationName)"\s*:'
    - request.json_path_matches: '^(query|variables|operationName)$'
    - response.body_matches: '"(data|errors)"\s*:\s*[\{\[]'
references:
  - https://portswigger.net/web-security/graphql
checklist:
  - id: introspection
    title: Introspection is enabled
    rationale: Introspection hands over the entire schema, which turns every other test here
      from guesswork into enumeration.
    impact: 4
    effort: 1
    likelihood: 0.6
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "__schema data in the response - type and field names."
    payloads:
      - {name: minimal probe, value: "{\"query\":\"{__typename}\"}"}
      - {name: schema types, value: "{\"query\":\"{__schema{types{name fields{name}}}}\"}"}
      - {name: full introspection, value: "{\"query\":\"query IntrospectionQuery {__schema {queryType {name} mutationType {name} types {...FullType}}} fragment FullType on __Type {kind name fields(includeDeprecated: true) {name args {name type {name}} type {name}}}\"}"}
  - id: introspection-alt-method
    title: Introspection blocked on POST but reachable another way
    rationale: The block is usually one middleware on one method, not a schema setting.
    impact: 4
    effort: 1
    likelihood: 0.4
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "Introspection answers over GET or a form-encoded POST where JSON POST was blocked."
    payloads:
      - {name: GET query param, value: "?query=%7B__typename%7D"}
      - {name: form content type, value: "Content-Type: application/x-www-form-urlencoded"}
      - {name: newline after keyword, value: "{\"query\":\"query\\n{__schema{types{name}}}\"}"}
  - id: field-suggestion
    title: Field suggestions leak the schema when introspection is off
    rationale: An error that says "Did you mean ...?" rebuilds the schema one guess at a time.
    impact: 3
    effort: 1
    likelihood: 0.5
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "Errors such as 'Did you mean ...' that name real fields."
    payloads:
      - {name: near-miss field, value: "{\"query\":\"{usr{id}}\"}"}
  - id: batching-dos
    title: Query batching and aliasing bypass rate limits
    rationale: Ten thousand aliased login attempts in one HTTP request defeats any per-request
      limiter, which is most of them.
    impact: 4
    effort: 2
    likelihood: 0.5
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "Many operations in one request all run - limits counted per request, not per operation."
    payloads:
      - {name: array batch, value: "[{\"query\":\"{__typename}\"},{\"query\":\"{__typename}\"}]"}
      - {name: alias batch, value: "{\"query\":\"{a:__typename b:__typename c:__typename}\"}"}
  - id: nested-depth
    title: No query depth or complexity limit
    rationale: Two types that reference each other let a short query demand an unbounded
      response.
    impact: 3
    effort: 2
    likelihood: 0.4
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "A deeply nested query is answered, slowly, instead of being rejected."
  - id: resolver-authz
    title: Authorization enforced at the query but not at the resolver
    rationale: The common GraphQL failure: the entry point is guarded, and a nested field
      reaches the same data without a check.
    impact: 5
    effort: 2
    likelihood: 0.5
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "Objects or fields your user should not read, reached through a nested path."
  - id: graphql-csrf
    title: Mutation reachable as a simple request
    rationale: A mutation that accepts GET or a form content type is a cross-site request
      away from being triggered by any page.
    impact: 4
    effort: 1
    likelihood: 0.3
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "A mutation succeeds when sent as GET or as a form-encoded POST - a request another site can make."
    payloads:
      - {name: form-encoded mutation, value: "Content-Type: application/x-www-form-urlencoded"}
  - id: injection-through-args
    title: Injection through resolver arguments
    rationale: Resolvers reach the same databases and the same shell as any other handler.
    impact: 5
    effort: 2
    likelihood: 0.3
    where: "the GraphQL request: the query text, or how it is sent"
    expect: "An error or a change in behaviour that shows the argument reaching a database or backend query."
    payloads:
      - {name: sql in argument, value: "{\"query\":\"{user(id:\\\"1' OR '1'='1\\\"){id}}\"}"}
---

You are analysing a **GraphQL** endpoint.

What matters here, in order:

1. **Is the schema obtainable?** Introspection, field suggestions in error messages, or a
   `.graphql`/`persisted-query` manifest in a JavaScript bundle. Everything downstream is
   cheaper once you have it.
2. **Which operations mutate?** Read the observed `operationName` and query text and separate
   queries from mutations. The mutations are where authorization and CSRF failures matter.
3. **Where is authorization actually enforced?** Look for the same object being reachable via
   two paths - a top-level query and a nested field on another type. That asymmetry is the
   characteristic GraphQL flaw and it is visible in the schema alone.

Read the actual query bodies in the traffic and name real types and fields. Do not invent
schema elements you have not seen. If only `__typename` probes are present, say the schema
is unknown.
