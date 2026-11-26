# ffffffminer

A Burp Suite extension that merges the functionality of
[param-miner](https://github.com/PortSwigger/param-miner) and
[js-miner](https://github.com/PortSwigger/js-miner) into one tool, rewritten on the modern
Montoya API and built for **Burp Suite Community**.

Neither upstream tool runs well on Community — js-miner is Professional-only because it
registers a scanner check, and param-miner degrades to printing into the output pane. This
reimplementation closes those gaps rather than working around them.

---

## Building

Requires a JDK 21. If you do not have one:

```bash
brew install openjdk@21
```

Then:

```bash
./build.sh clean build
```

The jar lands at `build/libs/ffffffminer.jar`.

> Use `./build.sh`, not `./gradlew`. Homebrew's `openjdk@21` is keg-only, so it is not on
> `PATH` and bare `gradlew` cannot find a JVM to launch itself. `build.sh` pins `JAVA_HOME`
> without touching your shell profile.

## Installing

**Extensions → Installed → Add → Extension type: Java →** select the jar.

The filename carries no version, so rebuilding overwrites the same path and **Reload**
picks up the new build with no re-adding. The iteration loop is:

```bash
./build.sh shadowJar
```

…then click Reload.

---

## What it does

Everything lives under one **ffffffminer** tab (Findings, Tasks, Log, Settings) and one
right-click menu grouped into three submenus.

### Parameter mining

Discovers inputs an application reads but never mentions, using bucketed binary search:
send a hundred candidate names in one request, and if the response is unchanged, eliminate
all hundred at once. Finding a handful among 65,000 candidates costs roughly
`baseline + k·log₂(n)` requests rather than 65,000.

| Scan | Notes |
|---|---|
| Guess query / body / JSON / cookie / header params | Five insertion points, each with adaptive batch sizing |
| Web cache poisoning | Requires a second independent cachebuster before reporting |
| Web cache deception | Path confusion; absent from upstream |
| Server-side prototype pollution | Published after param-miner's core work |
| GraphQL schema mining | Enumerates fields and arguments with introspection disabled |

### JavaScript and static file analysis

| Scan | Notes |
|---|---|
| Secrets and credentials | 46 rules in two tiers — see below |
| API endpoints | 20 patterns plus structural OpenAPI parsing |
| Framework build artifacts | Next.js route manifests, RSC payloads, inlined env vars |
| Subdomains | Public Suffix List, so `.co.uk` works |
| Cloud resources | 45 provider suffixes, generated so dots cannot be unescaped |
| Dependency confusion | npm, PyPI, RubyGems, Packagist, crates.io, Go, Maven |
| Source maps (inline and remote) | Reconstructs original source to disk |
| Content inventory | Reports what a host actually serves |

### Passive analysis

Community has no passive scanner. This registers an `HttpHandler` and runs the
non-network analysers over everything you browse, gated to Burp's Target scope, with a
content-hash dedup cache so a re-served bundle is analysed once. Toggleable; on by default.

### Findings and export

Findings persist to `~/.ffffffminer/` and reload on startup — Community cannot save
projects, so this is the only durable record. Export to **HTML, JSON, CSV or SARIF**.

---

## spidEy — attack-surface mapping and checklist

A second suite tab, in the same jar. Where the miner asks *"what did you miss on this
request"*, spidEy asks *"what should you be testing at all"*. It reads proxy history and the
sitemap, collapses them into the endpoints they actually represent, and produces a ranked,
evidence-linked checklist with concrete payloads.

The two share infrastructure — the task pool, the rate limiter, the RE2 regex engine, the
settings store — and nothing else. A checklist item never launches a miner scan.

### The pipeline

| Stage | What happens |
|---|---|
| Collapse | 50,000 requests become a few hundred `EndpointTemplate` rows. `/user/1` and `/user/9913` are one endpoint |
| Detect | Each bundled skill is matched against each endpoint, producing surfaces with quoted evidence |
| Rank | Impact × detector corroboration × test prior × cheapness, weighted by what was observed |

Path templating combines shape tests (`{id}`, `{uuid}`, `{oid}`, `{hash}`, `{token}`, `{date}`)
with a **cardinality rule** that catches worded slugs no regex could — `/product/red-shoes`
and `/product/blue-hat` are one route. Cardinality is applied left to right, because
collapsing one position changes which requests are siblings at the next. Two guards keep it
from eating real routes: it never fires at the root, so a brochure site's `/about` and
`/pricing` survive, and it never collapses a version vocabulary, because a forgotten `/v1`
still serving traffic is a finding rather than noise.

### Skills

Detection lives in `SKILL.md` files, not in Java. YAML frontmatter carries the match rules,
the tests and their payloads; the markdown body is the instruction set for the local model
when the AI pass lands. One file is both the detector and the prompt, so they cannot drift.

```yaml
---
id: file-upload
match:
  any:
    - request.content_type: "multipart/form-data"
    - request.body_matches: '(?i)filename="'
  none:
    - endpoint.is_static: true
checklist:
  - id: ext-bypass
    title: Extension allow/deny-list bypass
    impact: 5
    effort: 1
    likelihood: 0.7
    payloads:
      - {name: double extension, value: "shell.php.png"}
---
```

Twelve skills ship built in — file upload, GraphQL, IDOR/BOLA, SSRF, path traversal, mass
assignment, JWT, CORS, CSRF, business logic, REST API and exposed files. They are extracted to
`~/.ffffffminer/spidey/skills/` the first time the tab is opened, and a file there overrides
a built-in **by `id`**, so an edited copy under any filename still shadows the original.
Extending coverage is adding a markdown file; nothing is recompiled.

Matching is strictly declarative — a fixed verb vocabulary over requests, responses and
endpoints. There is no scripting engine, so a skill pasted from a writeup cannot execute code,
reach the filesystem or make a network call. Every pattern compiles through the project's
`RegexEngine`, which means RE2's linear-time guarantee applies to user-authored regexes run
against attacker-influenced bodies.

`impact`, `effort` and `likelihood` are three separate axes because they answer three
questions. `likelihood` is the test's prior — how often it pays off — and it exists because
surface confidence and test confidence are different things. Recognising "this is a REST API"
can be certain while "an older version is still reachable" stays a guess; without the
separation, a broad skill that matches many weak signals outranks a narrow one that observed
the actual flaw.

### Checklist state

State lives in a sidecar JSON file you choose, next to the Burp project — readable, diffable
in git, and shareable without shipping the whole project. It also works on Community, where
project-scoped extension data is memory-only.

Checklist item ids are `sha256(endpoint + skill + test)` and contain nothing derived. A retest
three weeks later against different object ids merges onto the same rows, so status and notes
come back while newly discovered surfaces arrive as TODO. The file contributes only the
tester's own state on load; titles, payloads and scores always come from the current skills.

### Local model assist

An explicitly-triggered second pass against Ollama or LM Studio on localhost. It is briefed
with the matching skill's own markdown body, so the model analysing an upload endpoint reads
the same document that knows how to spot one.

What it is fed is the **normalised surface**, never raw traffic — the same collapse that makes
the checklist tractable makes a whole engagement fit in one context window, and measurably
produces better findings than showing the model requests one at a time.

Three controls keep model output from being mistaken for a detection:

| Control | Effect |
|---|---|
| **Evidence grounding** | Every finding must quote text that is a literal substring of what the model was shown. Anything else is dropped, not downgraded. This is deterministic and is the single strongest defence available. |
| **Enum-constrained taxonomy** | `category` is a JSON-Schema enum of the loaded skill ids, so the sampler *cannot* emit a label outside the vocabulary. Without it a local model calls a `?url=` parameter an "Open Redirect" when it means SSRF — measured, not hypothetical. |
| **No CVE field** | Small models recall CVE *formatting* perfectly and CVE *content* not at all. The field is unrepresentable rather than discouraged. |

Findings arrive tagged `LLM`, badged in the UI, ranked below any corroborated rule finding, and
labelled as suggestions in the exported report.

The backend layer is two adapters, not one OpenAI client, because a single client breaks on
exactly what matters. Ollama is driven through its **native** API only — its `/v1` shim accepts
`options` with HTTP 200 and silently discards them, and 0.32 defaults `num_ctx` to the model's
full trained context (measured: 45.6 GB of VRAM for an 18.5 GB model). LM Studio needs an
explicit `/api/v1/models/load` preload because it JIT-loads at 8192 tokens whatever the model
supports. Token estimation uses per-content-type ratios rather than `chars/4`, which
underestimates HTTP by half and base64 by two thirds — in the direction that silently overflows
the window, where Ollama discards the *front* of the prompt and takes your instructions with it.

`.proxy(HttpClient.Builder.NO_PROXY)` is non-negotiable: extensions share one JVM, so another
extension setting `http.proxyHost` would otherwise reroute your prompts. Prompts never go
through Burp's HTTP API, which would subject them to the engagement's SOCKS settings and write
every one into Logger. The configured base URL is asserted to be loopback before anything is
sent.

**Privacy note worth knowing:** LM Studio writes complete prompts and responses in plaintext to
`~/.lmstudio/server-logs/`, indefinitely. Ollama does not. Redaction is on by default and
replaces credentials with typed placeholders (`<JWT>`, `<SESSION>`) so the model still sees the
shape.

### Safety model

Three modes, always visible in the toolbar, defaulting to the one where nothing can surprise
anybody:

| Mode | What it permits |
|---|---|
| **Passive** (default) | Nothing is sent, ever |
| **Safe-active** | Only the read-only probe catalogue, in scope, throttled, audited |
| **Attack** | Unlocks the per-item runner — which still previews and asks first |

Safe-active probes come from an explicit catalogue, not a rule, because "safe" is not a
property that can be inferred: `/robots.txt`, `/.well-known/security.txt`, OpenAPI documents,
`OPTIONS`, a CORS reflection check, source maps, `/.git/HEAD`, and a GraphQL introspection
query. Every one is a request a tester makes by hand in the first five minutes.

Three guards apply per request and none is configurable: the mode, Burp's own target scope, and
a policy that refuses non-read-only methods, anything carrying a value in a parameter, and any
path that reads like an action (`delete`, `pay`, `transfer`, `logout`…) matched as whole words
so `/api/orders` survives while `/account/delete` does not. Rate limiting reuses the project's
`AdaptiveRateLimiter`, which backs off on 429/503 rather than obeying a number someone guessed.

**The policy lives in a package that cannot import Burp**, enforced by an architecture test.
That is what lets every one of these decisions be pinned down in a unit test instead of
discovered by pointing the tool at somebody's production system.

The **Activity** tab records every request spidEy originated *and every one it refused*, with
reasons, exportable as TSV. A log of successes cannot demonstrate that anything was withheld.
The **Stop** button cancels every running task at once.

### Per-item attack runner

Select a checklist item, press Run, and see the literal requests before deciding. One payload
into one insertion point per request, so a changed response implicates exactly one thing. Every
plan opens with a no-payload baseline, because "the response was 500" means nothing if the
endpoint already returned 500. Results are diffed on status, length band, newly-appearing error
markers and timing, and capped at 120 requests per item — with the cap reported rather than
silently applied.

There is no "run everything" path and nothing fires on its own.

### Reporting

`Report…` exports Markdown, leading with a **coverage table** — endpoint by endpoint, items,
worked, confirmed. That is what a retest or a peer review actually asks for; a list of findings
only says what was found, not what was looked at and cleared.

## Notable differences from upstream

**Secret detection is two-tier.** js-miner had one rule: a keyword near a quoted value,
filtered by entropy ≥ 3.5. There are now 40 provider-format rules (`ghp_`, `AKIA`,
`sk_live_`, `xoxb-`, JWTs, PEM keys…) reported Certain with *no* entropy check — the prefix
is the evidence, and `ghp_000…000` is low-entropy and completely valid. The keyword
approach is kept as an explicitly-labelled lower tier.

**Bugs fixed, with regression tests asserting the old behaviour is gone:**

- Source map discovery was a bare `.map` append, ignoring the `sourceMappingURL` comment
  the bundler wrote into the file. Six candidate origins now, best-first.
- Root domain came from the last two labels, so `app.example.co.uk` gave `co.uk` and the
  subdomain search matched every unrelated UK domain in the file.
- Cloud URL regex had unescaped dots — `s3.amazonaws.com` also matched `s3Xamazonaws0com`.
- Content matching was file-extension only, missing JavaScript at extensionless paths and
  anything with a query string after the extension.
- Endpoint extraction caught only `.get(…)`-style calls — no `fetch`, no XHR, no OpenAPI.
- Index maps and `sourceRoot` were unhandled; maps without `sourcesContent` were discarded
  even though their paths disclose the whole internal tree.

**Safety choices worth knowing about:**

- Credential validation exists but is **off by default** — verifying a key transmits it to
  a third party and records it in their logs.
- Network-using analysers never run passively. Nothing emits traffic to npm or PyPI
  because you loaded a page.
- Prototype pollution modifies process-wide state on the target. The scan attempts
  clean-up and says so plainly in the finding.
- Source map paths are attacker-controlled. `SafePaths` rejects rather than collapses
  `..`, decodes exactly once, and refuses symlinks — covered by two fuzzers over 6,000
  hostile inputs.
- Adaptive rate limiting backs off on 429/503/403 and recovers gradually.

---

## Architecture

```
core/     shared contracts: Finding, ScanRegistry, matching engine, HTTP client
config/   typed settings registry with immutable snapshots
task/     thread pools, cancellation, per-host fairness, adaptive backoff
report/   finding pipeline and deduplication
store/    persistence: append log plus snapshot
ui/       one suite tab, generated from the registries
menu/     context menu, generated from the registries
param/    parameter mining engine and its scans
js/       static file analysers
passive/  the always-on engine
oast/     pluggable out-of-band providers
```

`ui` and `menu` never import an engine; engines register a `ScanDescriptor` and get a menu
entry and settings editors for free. [ArchitectureTest](src/test/java/com/ffffff/miner/ArchitectureTest.java)
enforces that, plus five other layering rules.

**One runtime dependency**: RE2/J, relocated. Montoya is `compileOnly` — bundling it would
break class identity against Burp's own copy. Jackson, Guava and commons are deliberately
avoided because Burp ships unversionable copies of all three.

## Performance

Detection runs on every proxied response, so throughput is a correctness concern. An
Aho-Corasick prefilter over the mandatory literals of every pattern decides in one linear
pass which patterns can possibly match; only those run their regex.

Measured on a 4.8 MB bundle with 37 patterns:

| | |
|---|---|
| Prefilter alone | 339 MB/s |
| Full set, all patterns labelled | **271 MB/s** |
| Full set, two patterns unlabelled | 11 MB/s |

Because that 25× cliff is so easy to fall off, `PatternSet.add()` **requires** literals and
throws without them; a genuinely unfilterable pattern must call `addUnfiltered()`
explicitly.

## Testing

```bash
./build.sh test
```

589 tests, 6 of them skipped unless you opt in to the ones that reach a real host or a
local model. The ones carrying the most weight:

- **`BucketSearchTest`** runs the mining algorithm against a simulated application —
  including a page with a rotating CSRF token, a WAF, a request-size limit and a flaky
  connection — and asserts the search stays logarithmic.
- **`SafePathsTest`** fuzzes 6,000 hostile paths; the only allowed outcomes are *contained*
  or *explicitly refused*.
- **`PatternSetTest`** differentially tests prefiltered against unfiltered matching over
  300 random inputs — skipping work is only acceptable if it is provably equivalent.
- **`ArchitectureTest`** enforces the layering rules.

## Attribution

See [NOTICE](NOTICE). Both upstream projects are Apache 2.0; the bundled wordlists are
copied verbatim from param-miner. The bucketed search technique and the cache poisoning
research are the work of James Kettle and PortSwigger; the static-file analysis feature set
is derived from Mina M. Edwar's js-miner.

## License

[MIT](LICENSE) — use it, change it, ship it, sell it. The only condition is that the
copyright notice travels with it.

Bundled third-party files keep their own licences, which MIT does not and cannot override:

| Component | Licence |
| --- | --- |
| `src/main/resources/wordlists/*.gz` | Apache 2.0 (verbatim from param-miner) |
| `src/main/resources/psl/public_suffix_list.dat.gz` | MPL 2.0 (Mozilla) |
| RE2/J (shaded into the jar) | BSD-3-Clause style |

See [NOTICE](NOTICE) for the full record.
