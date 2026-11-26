---
id: exposed-files
name: Exposed Files and Debug Endpoints
version: 1
owasp: ["WSTG-CONF-04", "API8:2023"]
match:
  any:
    - request.path_matches: '(?i)/(\.git|\.svn|\.hg|\.env|\.DS_Store|\.htaccess|\.htpasswd|web\.config|composer\.(json|lock)|package(-lock)?\.json|yarn\.lock|Gemfile(\.lock)?|requirements\.txt|Dockerfile|docker-compose\.ya?ml|\.npmrc|\.dockerignore)(/|$)'
    - request.path_matches: '(?i)/(actuator|debug|trace|console|admin/debug|_profiler|phpinfo\.php|server-status|server-info|metrics|health|env|heapdump|threaddump|jolokia)(/|$)'
    - request.path_matches: '(?i)/(swagger|swagger-ui|api-docs|openapi|redoc|graphiql|playground|v[0-9]+/api-docs)(/|$|\.json|\.ya?ml)'
    - request.path_matches: '(?i)\.(bak|old|orig|save|swp|tmp|log|sql|dump|tar|tar\.gz|zip|7z|rar|conf|config|ini|yml|yaml|pem|key|p12|pfx)$'
    - request.path_matches: '(?i)/(backup|backups|dump|dumps|old|tmp|temp|test|dev|staging|internal|private)(/|$)'
references:
  - https://portswigger.net/web-security/information-disclosure
checklist:
  - id: confirm-served
    title: Confirm the file is actually served, not just routed
    rationale: A 200 with an HTML error page is not exposure. Check the body and the content
      type, not the status.
    impact: 4
    effort: 1
    likelihood: 0.8
    where: "this path, requested on the same host"
    expect: "A 200 with the file's real content, not the site's normal page or a soft 404."
  - id: vcs-directory
    title: Version control directory is readable
    rationale: A readable .git is the entire source tree, including whatever was committed and
      later deleted.
    impact: 5
    effort: 1
    likelihood: 0.3
    where: "this path, requested on the same host"
    expect: "ref: refs/heads/... from .git/HEAD, or readable objects - the source can be rebuilt."
    payloads:
      - {name: git head, value: "/.git/HEAD"}
      - {name: git config, value: "/.git/config"}
      - {name: git index, value: "/.git/index"}
      - {name: git packed refs, value: "/.git/packed-refs"}
      - {name: svn entries, value: "/.svn/entries"}
  - id: env-and-config
    title: Environment or configuration file is readable
    impact: 5
    effort: 1
    likelihood: 0.3
    where: "this path, requested on the same host"
    expect: "Key=value lines with credentials, keys or connection strings."
    payloads:
      - {name: dotenv, value: "/.env"}
      - {name: dotenv variants, value: "/.env.local"}
      - {name: dotenv variants, value: "/.env.production"}
      - {name: laravel log, value: "/storage/logs/laravel.log"}
  - id: actuator-endpoints
    title: Management endpoints are reachable
    rationale: Spring Boot Actuator in particular ranges from harmless to a heap dump
      containing session tokens.
    impact: 5
    effort: 1
    likelihood: 0.4
    where: "this path, requested on the same host"
    expect: "Configuration, environment variables or a heap dump from the management endpoint."
    payloads:
      - {name: index, value: "/actuator"}
      - {name: env, value: "/actuator/env"}
      - {name: heapdump, value: "/actuator/heapdump"}
      - {name: mappings, value: "/actuator/mappings"}
      - {name: jolokia, value: "/actuator/jolokia/list"}
  - id: api-documentation
    title: API documentation is public
    rationale: Not usually a finding on its own, but it hands over the full endpoint inventory,
      which makes everything else cheaper.
    impact: 2
    effort: 1
    likelihood: 0.5
    where: "this path, requested on the same host"
    expect: "An OpenAPI or Swagger document listing endpoints, including ones the UI never calls."
    payloads:
      - {name: openapi json, value: "/openapi.json"}
      - {name: swagger json, value: "/swagger.json"}
      - {name: springdoc, value: "/v3/api-docs"}
      - {name: swagger ui, value: "/swagger-ui/index.html"}
  - id: backup-and-source
    title: Backup or source archive left in the webroot
    impact: 5
    effort: 1
    likelihood: 0.25
    where: "this path, requested on the same host"
    expect: "An archive or source file downloads - .zip, .bak, .tar.gz, .php~ and similar."
    payloads:
      - {name: editor backup, value: "{file}.bak"}
      - {name: vim swap, value: ".{file}.swp"}
      - {name: tilde backup, value: "{file}~"}
      - {name: archive, value: "/backup.zip"}
      - {name: db dump, value: "/dump.sql"}
---

You are analysing a **path that looks like an exposed file or a management endpoint**.

The whole value here is separating real exposure from routing noise:

1. **What was actually returned?** A 200 whose body is the application's HTML shell means the
   SPA router caught the request - that is not exposure. Look for a content type and a body
   shape that match the file being requested.
2. **How much does it give away?** Rank by what the content enables: credentials and source
   beat an endpoint inventory, which beats a version banner.
3. **What does it imply about siblings?** A readable `/.env` means the webroot serves dotfiles,
   so the other dotfiles are worth requesting. A reachable `/actuator` means the rest of the
   actuator tree is worth enumerating.

Report only paths present in the traffic you were given. Do not invent paths that were never
requested - proposing them is the safe-active probe runner's job, not yours.
