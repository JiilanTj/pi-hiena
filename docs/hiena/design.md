# Hiena design

Status: proposed architecture, decided in [decisions.md](decisions.md). Binding security rules are in
[security.md](security.md); tool contracts in [tools.md](tools.md); storage in [data-model.md](data-model.md);
sequencing in [roadmap.md](roadmap.md).

## 1. Goals and non-goals

Hiena is an agentic bug-hunting harness for authorized security testing on macOS first. It should let an agent:

1. Open and drive a Chrome with real authenticated sessions, visibly and under user control.
2. Observe the HTTP requests and responses the browser makes and have them stored as searchable flows.
3. Search, inspect, replay (with modifications), and diff traffic.
4. Capture findings with evidence, where "verified" means a deterministic re-run passed.
5. Work inside an engagement scope enforced by code, with an audit trail of every action.

Non-goals for the first phases:

- Not a vulnerability scanner suite. No built-in payload library or scanner in the MVP; tools plus code mode are
  the extension point.
- Not a full Burp replacement. Proxy interception exists for capture; interactive breakpoints can come later.
- Not an OS sandbox for arbitrary shell commands. Scope covers Hiena's own tools; `bash` remains whatever Pi's
  coding tools allow until isolation lands (phase 6).
- Not a Tauri desktop app, not a multi-user server, not a cloud service. Local single-user macOS first.
- Not MCP-first. Hiena's tools are native Pi tools; MCP stays available through Pi for third-party integrations.

## 2. Foundation

Do not build the agent runtime, provider handling, tool loop, TUI, or session tree. Reuse Pi:

| Need | Source in this repo |
| --- | --- |
| Agent loop, tools, sessions, compaction, extension API, code mode | `packages/coding-agent`, `packages/agent` |
| Model providers, auth, model catalog | `packages/ai` |
| Sandboxed JavaScript orchestration of tools | `packages/codemode` (via Pi's `codemode` tool) |
| Durable sessions, hooks, approvals, subagents, task graph (phase 3) | `packages/durable` |
| Plugin/web runtime if needed for the local inspector (phase 3) | `packages/chord`, patterns from `apps/p4` |
| MCP client for external tools | `packages/mcp` |
| Remote/sandboxed execution environments (phase 6) | `packages/env` |

Fork policy: upstream packages stay unchanged unless a decision records why they must change. Hiena-specific
code lives in `packages/hiena-core`, `packages/hiena-pi`, `apps/hiena`, and `extensions/hiena-chrome`.

Why a separate service instead of an in-process Pi extension:

- Scope, redaction, audit, and finding transitions must hold even if the model or extension code is manipulated.
  Keeping them in another process with the store's only writer makes bypass a code change, not a tool argument.
- Browser and proxy are separate processes anyway; their lifecycle, crash isolation, and streams belong to one
  owner.
- Several Pi sessions and the CLI can share one engagement, browser, proxy, and flow store.
- A future local web inspector and standalone app talk to the same service.

## 3. System overview

```text
                         ┌────────────────────────────────────────────┐
                         │ Pi (pi -e @pi-hiena/pi, or later hiena app)│
                         │  agent loop · sessions · codemode           │
                         └───────────────┬────────────────────────────┘
                                         │ @pi-hiena/pi tool calls
                                         │ NDJSON over unix socket (0600)
                                         ▼
┌──────────────────────────────────────────────────────────────────────────────┐
│ Hiena service (apps/hiena entry, @pi-hiena/core)                             │
│                                                                              │
│  tool dispatch → schema check → engagement → scope check → rate limits       │
│       ├─ HTTP client (raw send / replay, scope-aware DNS + redirects)        │
│       ├─ browser controller (CDP over `--remote-debugging-pipe`)             │
│       ├─ proxy supervisor (spawns mitmproxy + addon; unix socket)            │
│       ├─ flow store (SQLite) + artifact store (content-addressed files)      │
│       ├─ evidence / findings / validations                                   │
│       └─ audit log (SQLite, append-only)                                     │
└───────┬─────────────────────┬──────────────────────┬─────────────────────────┘
        │ CDP pipe            │ Unix socket          │ SQLite WAL + artifacts
        ▼                     ▼                      ▼
  Dedicated Chrome      mitmproxy sidecar      $HIENA_HOME/engagements/<id>/
  (one profile per      (Python addon;         hiena.sqlite · artifacts/
   engagement)           phase 2)
```

The model sees only tool results. It never talks to SQLite, Chrome, mitmproxy, the artifact directory, or the
Keychain directly through Hiena. Pi's own file and bash tools, when enabled, remain a separate channel (see
[security.md](security.md#isolation-and-non-guarantees)).

### Runtime data

`HIENA_HOME` defaults to `~/.pi-hiena`; directory mode `0700`, files `0600`:

```text
$HIENA_HOME/
  config.json                      global settings (paths, defaults)
  state.json                       active engagement id
  service.lock                     singleton lock
  run/
    hiena.sock                     service socket for adapters, mode 0600
    spool/                         transient sidecar/spool files
  profiles/<profile-id>/           dedicated Chrome user-data-dir (0700)
  proxy-conf/                      mitmproxy confdir: CA key/cert, generated certs (0700)
  engagements/<engagement-id>/
    hiena.sqlite                   engagement DB (WAL)
    artifacts/<aa>/<bb>/<sha256>   content-addressed bodies, screenshots, downloads
    exports/                       generated reports/exports
```

One engagement is active at a time per service. The active engagement is chosen by the user through the CLI
(`hiena use <id>` or `HIENA_ENGAGEMENT`); model-facing tools have no engagement parameter, so the model cannot
switch to a broader engagement. The data model is in [data-model.md](data-model.md).

## 4. Service

`apps/hiena` starts the service (`hiena service`); the Pi extension auto-starts it detached if missing and
connects to `$HIENA_HOME/run/hiena.sock`. A lock file ensures one service per `HIENA_HOME`.

### Protocol

- One NDJSON stream per adapter connection; requests carry `id`, `tool`, `args`, `sessionId?`, `toolCallId?`;
  responses carry the same `id` plus a tagged result. A `cancel` frame for an in-flight `id` aborts the action
  (browser waits, HTTP requests, replays). Adapter disconnect cancels outstanding actions from that connection.
- The service validates arguments against the tool's schema before dispatch. Tool availability depends on the
  phase; unknown tools return `not_supported`.
- Concurrent calls are allowed: Pi's code mode scripts may call tools in parallel with `Promise.allSettled`.
  Read tools run concurrently; SQLite writes and rate-limit tokens are serialized per engagement.
- No TCP listener for the service in phase 1. Socket permissions plus the `0700` directory restrict access to the
  same OS user; same-user processes are inside the trust boundary (see security.md).

### Tool call pipeline

Every call runs in this order, and every stage writes an audit record with the outcome:

1. **Schema validation** of `args` (trust boundary).
2. **Engagement resolution**: fail with `engagement_missing` if none is active.
3. **Tool-specific preconditions**: phase, required resources (browser started, proxy running).
4. **Scope check** for active actions (see section 5) and rate-limit admission.
5. **Execute**: perform the action; record flows/artifacts/evidence/findings as applicable.
6. **Present**: redact, cap, and truncate model-visible output; never expose raw secrets or unbounded bodies.
7. **Audit**: append the event; commits for state-changing tools are done before returning success.

Blocked active requests never reach the target: they return `scope_denied` with a reason and are audited. Failed
network exchanges that passed scope are recorded as flows with an error and returned as an error summary.

### `@pi-hiena/pi` adapter

A Pi extension package that registers the phase's tools with `pi.registerTool`. Tool execution forwards to the
service over the socket and maps the response into Pi's tool result format (text plus structured details). The
adapter holds no policy state, no store connections, and no credentials. Because it is an ordinary Pi tool
registration, code mode can call the tools as `tools.flow_search(...)`, `tools.http_send(...)` and so on, which
is the recommended way to script fan-out, filtering, and loops without flooding model context.

## 5. Engagement and scope engine

An engagement is created by the user (`hiena init <name>`) with an empty default-deny scope. Scope rules,
limits, and policy are versioned; every revision is stored and referenced by flows and audit entries. Only the
CLI modifies scope (`hiena scope ...`); there is no model tool to change it, and published changes are audited
with actor `user`. `scope_status` lets the model read the current policy.

The scope engine evaluates every active Hiena action: `http_send`, `flow_replay`, `finding_verify` replay,
`browser_open` with a URL, `browser_navigate`, and navigations caused by `browser_click` / `browser_press` /
`browser_type` submitting a form. Rules are host/scheme/port/path/method matchers with deny-wins and
default-deny; no regex. The full policy shape and evaluation algorithm, including normalization, redirects,
DNS/private-address blocking, and rate limits, are in
[data-model.md](data-model.md#scope-policy) and [security.md](security.md#scope-enforcement).

Rate limits and concurrency budgets are part of policy, enforced by the service across all sessions and code
mode scripts. Backoff on 429/503 with `Retry-After` counts against the same budget.

## 6. Browser subsystem

### Dedicated profile (default, phase 1)

- One Chrome profile per engagement under `$HIENA_HOME/profiles/<profile-id>/` (default profile id equals the
  engagement id), launched headed by the service on demand. `HIENA_CHROME_HEADLESS=1` runs Chrome headless for
  CI and fixture tests. The user logs in manually once; cookies and storage persist in the profile.
- Launch flags: dedicated `--user-data-dir`, `--remote-debugging-pipe` (no TCP debugging port),
  `--no-first-run`, `--no-default-browser-check`, and `--proxy-server=http://127.0.0.1:<port>` when the proxy
  capture is enabled. Chrome is discovered at the standard macOS location or `HIENA_CHROME_PATH`; a missing or
  incompatible Chrome fails with `browser_unavailable`.
- The service owns a small CDP client over the pipe (null-terminated JSON frames) instead of embedding
  Playwright/Puppeteer: deterministic behavior, no browser download, and exact control over which domains are
  attached and captured. The service tracks tabs in memory (`tab_*` handles); after a service restart tabs are
  gone but the profile's cookies remain.
- Tools: open/list/close tabs, navigate with scope-checked redirects, snapshot the page into a compact text tree
  with element refs, click/type/press/scroll/wait, viewport/page screenshot, console log read. Exact contracts
  are in [tools.md](tools.md).
- Snapshot refs (`e12` style) resolve to CDP backend nodes tracked by the controller. Navigation, reload, or
  removed nodes make old refs fail with `ref_stale`; the agent re-snapshots. Actions require refs from the
  tab's latest snapshot generation.
- Network capture: attach `Network`, `Page`, `Runtime`, `Log`, and `Fetch` domains per tab. Completed requests
  become flows with source `browser`, including failures, redirect hops, and WebSocket frames (messages tool in
  phase 2; capture can record them from phase 1). Response bodies are fetched via `Network.getResponseBody`;
  evicted bodies set `body_unavailable`.
- Navigation guard: main-frame document navigations triggered by tool actions are intercepted via `Fetch`;
  out-of-scope targets fail the request and surface as `scope_denied`. Subresource loads (scripts, images,
  fonts, XHR the page itself starts) are recorded; blocking them is an optional strict policy in phase 2+.
- Screenshots are returned as image blocks to the model and stored as artifacts. Downloads stay in the dedicated
  profile's download directory under `$HIENA_HOME` and are never opened or executed automatically.
- No JavaScript evaluation tool in phase 1. A later `browser_eval` needs a separate decision because arbitrary
  page-context script crosses trust boundaries; page scripting for authenticated replay uses the narrow
  `http_send` browser-auth path.

### Personal Chrome (phase 3)

Chrome 136+ refuses remote debugging on the default user-data directory, and reading a personal profile's cookie
files is brittle and unsafe. Personal mode is therefore an MV3 extension in `extensions/hiena-chrome`:

- The user loads the extension in their normal Chrome profile. `hiena chrome pair` prints a one-time pairing
  code; the extension connects outbound to a loopback-only WebSocket on the service with the code, and receives
  a per-install token stored in extension storage.
- `chrome.debugger` attaches to one tab at a time only after an explicit user action in the extension popup
  ("Share this tab"). Chrome shows its debugging infobar; the user can detach or close the tab at any time.
  Unshared tabs' URLs, titles, and content are never sent to the service.
- The service sends CDP commands through the extension bridge; capture uses the same network pipeline. No access
  to the profile directory, cookie database, or other tabs.
- Tool calls that act on a shared tab use the same tab handles; if the user detaches, calls fail with
  `tab_not_found`.

### CAPTCHA, MFA, and manual steps

Dedicated mode is headed and personal mode shares a real tab so the user can complete login, MFA, and CAPTCHA
manually. A `browser_wait({ for: { kind: "user" } })` wait lets the agent pause for human action (implemented in
phase 1 as a bounded wait; audit records it).

## 7. Flow capture, HTTP client, replay, diff

### Flow store

All captures become flows in one table with `source`:

| Source | Origin |
| --- | --- |
| `browser` | CDP `Network` capture from dedicated or shared tabs |
| `proxy` | mitmproxy addon events (phase 2) |
| `http` | Hiena's guarded HTTP client (`http_send`) |
| `replay` | `flow_replay` and `finding_verify` re-sends |

A flow is one request/response exchange including its error, timing, and both bodies (raw bytes in the
content-addressed artifact store, decoded preview computed on read). Redirect hops are separate flows. A failed
connection or TLS error still records a flow with an `error_code` and no response. Scope-blocked attempts are not
flows because nothing was sent; they are audit records.

Capture is asynchronous: network events enter a bounded in-memory queue and are written by the store's single
writer. Completed flows are visible to `flow_search` after commit; in-flight requests are not listed. Bounded
queues drop capture under extreme load and increment a `dropped` counter surfaced by `proxy_status` / logged
in audit; traffic forwarding is never stalled by the store. Body capture caps and truncation flags are in
[data-model.md](data-model.md#artifacts).

### Guarded HTTP client

`http_send` and `flow_replay` use Hiena's own HTTP client (Node `undici` with a custom DNS lookup), not the
shell:

- Scope check before connect; every redirect hop re-checked; redirects default to manual (`3xx` returned for
  the agent to decide), `follow` follows at most five hops inside scope.
- DNS resolution enabled for private-address policy; the connection pins the vetted resolved address for that
  attempt to narrow DNS rebinding.
- Hop-by-hop headers managed by the client (`host`, `content-length`, `connection`, `transfer-encoding`).
- Response decompression with size caps; binary bodies stored but not returned as text.
- Every attempt is a flow; headers are stored raw locally, redacted on every model-visible path.

### Replay and diff

`flow_replay` takes a stored flow and resends it with overrides: method, URL, header set/remove by name, body
replace/remove, and transport:

- `raw`: uses the stored request as-is, including stored `Cookie`/`Authorization` headers the model never saw,
  then applies overrides. Header set replaces by name; remove deletes by name. This preserves session
  credentials without exposing them and lets the agent remove or change a cookie by name.
- `tab`: builds the request from the stored one in a chosen browser tab's page context (drops browser-managed
  headers, uses the browser's live cookies and credentials). CORS limitations of page-context fetches apply;
  failures are reported, and raw replay with inherited headers is the fallback.

Overrides are recorded with the replay flow (`parent_flow_id`) and audited. `flow_diff(a, b)` is computed in
the service, deterministically: status, redacted header changes, and body comparison (text unified diff or JSON
structural change summary with bounded preview). `finding_verify` is a replay plus a deterministic predicate;
see section 8.

### Proxy sidecar (phase 2)

- `mitmdump` from the user's installation (Homebrew, pipx, or python venv; documented version range) runs as a
  child of the service with `--scripts packages/hiena-core/sidecars/mitmproxy/addon.py` and a per-engagement
  `confdir` (`$HIENA_HOME/proxy-conf`), listening on `127.0.0.1:<port>` only.
- The addon streams NDJSON envelopes to a service unix socket (`run/proxy-<engagement>.sock`, mode `0600`) after
  a version handshake: completed flows with request/response, WebSocket messages, stats with drop counters.
  Bodies above the capture cap are truncated and flagged; queue overflow drops flows with counters instead of
  blocking the proxy.
- The CA is generated into the confdir (`0700`). `hiena proxy trust-ca` shows the fingerprint and runs the
  macOS trust command with user authentication; nothing auto-trusts a CA. `untrust` removes it. The CA key never
  leaves the confdir and is never returned by a tool.
- The dedicated browser uses the proxy via `--proxy-server` when enabled; other apps are not routed
  automatically. The model cannot start/stop the proxy or change its port; `proxy_status` is read-only.
- Scope remains enforced on Hiena's active tools (`http_send`, `flow_replay`, browser navigations). The proxy is
  passive capture for whatever the user routes through it; strict egress blocking at the proxy is an optional
  policy for later.

## 8. Evidence, findings, validation

Evidence is immutable: `evidence_save` references existing flows and artifacts with a title and note, returns
`evd_*`, and cannot be edited or deleted by the model. Findings (`fnd_*`) carry title, severity, category,
target URL, summary, steps, CWE, linked evidence, and status:

```text
hypothesis ──(≥1 evidence)──▶ reproduced ──(passing finding_verify)──▶ verified
     │                             │                                      │
     └──────────────▶ rejected ◀───┴──────────────────────────────────────┘
```

`finding_update` can move between `hypothesis`, `reproduced`, and `rejected` (reproduced requires evidence).
Only `finding_verify` can set `verified`: it takes a finding, the flow whose request should be re-sent, and a
deterministic check (`status`, `header_contains`, `body_contains`, `json_equals`, described in
[tools.md](tools.md#finding_verify)). The service replays the request fresh inside scope/rate limits, records the
new flow, evaluates the check, stores a `val_*` validation record, and sets `verified` only when the check
passes. A failed check leaves the status unchanged and returns details. Users can override statuses from the
CLI, audited with actor `user`.

## 9. Model-facing outputs and code mode

- Every model-visible output passes one presenter: fixed header redaction, body caps, byte limits, binary
  descriptions instead of bytes, artifact hashes instead of paths unless a path is explicitly useful. Exact
  limits are in [tools.md](tools.md#limits).
- Truncation is explicit: `truncated: true`, `size`, `artifactHash` for the full bytes. Never return an
  unbounded body, header list, or diff to the model.
- Code mode is the intended fan-out mechanism: a QuickJS script can call `flow_search` and filter in script,
  loop `flow_replay` variants, call `flow_diff`, and return a small summary. The script has no filesystem,
  network, or timers; every tool it calls still passes through the service's scope, rate limits, and audit.
  `finding_verify` should be preferred over hand-rolled verification loops.

## 10. Agent runtime and orchestration

- **Phase 1-2**: Pi with `@pi-hiena/pi` as a package/extension; sessions, compaction, model selection, and
  tool rendering are Pi's. Instructions in the extension explain the scope rules and evidence workflow but are
  not enforcement. Scripts and reusable investigation recipes can live as Pi skills or code mode scripts.
- **Phase 3+**: `apps/hiena` standalone runtime on `@earendil-works/pi-durable`: durable conversations, resume
  after crash, `beforeTool` gates with signals for user approval of configured high-impact actions, and
  subagent tool allowlists. Reference patterns are in `packages/durable/README.md` and `apps/p4/docs/harness.md`;
  Hiena does not depend on Chord/p4 unless the local web inspector adopts Chord's web client.
- **Phase 5**: role separation through Durable subagent allowlists: recon (read-only extraction tools), web
  (browser + flows), validator (`finding_verify` only, cannot create evidence), lead (orchestration). No
  subagents in the MVP.

## 11. Web inspector and desktop shell

Phase 3 adds a local read-only inspector (flows, evidence, findings) served on loopback with a per-run token,
like p2/p4's sign-in pattern, to browse what the agent captured and produced. Mutations stay in CLI or agent
tools for now; scope edits remain CLI-only. No Tauri shell until the CLI + web workflow is proven; if added
later it is only a window around the same local service.

## 12. Lifecycle, failure, and performance

- Service owns child processes: dedicated Chrome and mitmproxy. On clean exit it terminates children; on crash,
  the OS cleans up its children, and the socket/lock are reclaimed at next start (stale lock check). SQLite WAL
  recovery keeps committed flows/evidence/findings/audit.
- Failure mapping: missing Chrome/pipe failure → `browser_unavailable`; disconnected shared tab / extension
  offline → `tab_not_found` or `browser_unavailable`; missing `mitmdump` → `proxy_status.available: false` and
  proxy actions `proxy_unavailable`; artifact write failure marks the flow body missing and records an audit
  entry; store write failure fails the tool call (no silent success).
- Single writer for SQLite; WAL allows read tools concurrently; capture batch commits keep write latency low.
  Targets: tool dispatch overhead under 10 ms excluding network/browser/disk, flow search p95 under 50 ms at
  100k flows with indexed filters, browser snapshot under 200 ms on ordinary pages. These are budgets to measure
  in phase 1 benches, not guarantees.
- Storage is never pruned automatically. Engagements are deleted by user CLI; `hiena gc` removes artifacts
  unreferenced by any flow/evidence later.

## 13. Open questions

These are explicitly undecided; resolve in the named phase and log the decision in [decisions.md](decisions.md):

1. `browser_eval` (page-context JS execution): ever, and with what restrictions? (phase 3+)
2. Proxy default on/off per engagement, and whether to add strict out-of-scope blocking at the proxy. (phase 2)
3. Web inspector stack: plain server + React vs Chord web client. (phase 3)
4. Standalone session runtime details on Durable: how sessions map to engagements and how approval gates are
   surfaced in CLI/TUI. (phase 3)
5. Exact path-canonicalization edge cases for scope matching (encoded slashes, dot segments, trailing dots in
   hostnames) are pinned by implementation tests before phase 1 ships.
6. Report formats for export (Markdown/JSON/HTML) and whether reports embed raw request/response or redacted
   views. (phase 5)
7. Retention defaults and `hiena gc` policy. (phase 2+)
8. Whether Pi's built-in `bash` should be offered in the default Hiena profile or only with isolation (phase 6).
