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
- Not an OS sandbox for Pi's own coding tools outside the strict profile. Scope covers Hiena's tools and browser
  actions; Pi's built-in shell/file tools remain whatever Pi allows unless strict mode is enabled (D23). The only
  Hiena shell tool, `sandbox_exec`, runs in a network-none container; phase 6 documents the residual container
  and trust-boundary risks.
- Not a Tauri desktop app, not a multi-user server, not a cloud service. Local single-user macOS first (Tauri
  deferred by D24).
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
    exports/                       generated reports/exports (0700, files 0600)
    sandbox/                       per-engagement writable workspace mounted at /work in sandbox_exec containers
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
user modifies scope (`hiena scope ...`, or explicit user actions in the Pi extension: editing/confirming the
first-prompt scope proposal, `/hiena-scope`, or approving a `scope_add` proposal, D25/D32); there is no model tool
that changes scope directly, and published changes are audited with actor `user`. `scope_status` lets the model
read the current policy.

The scope engine evaluates every active Hiena action: `http_send`, `flow_replay`, `finding_verify` replay,
`browser_open` with a URL, `browser_navigate`, `browser_history`, and navigations caused by `browser_click` /
`browser_hover` / `browser_select` / `browser_press` / `browser_type` submitting a form. Rules are
host/scheme/port/path/method matchers with deny-wins and
default-deny; no regex. The full policy shape and evaluation algorithm, including normalization, redirects,
DNS/private-address blocking, and rate limits, are in
[data-model.md](data-model.md#scope-policy) and [security.md](security.md#scope-enforcement).

Rate limits and concurrency budgets are part of policy, enforced by the service across all sessions and code
mode scripts. Backoff on 429/503 with `Retry-After` counts against the same budget.

## 6. Browser subsystem

### Dedicated profile (default, phase 1)

- One Chrome profile per engagement under `$HIENA_HOME/profiles/<profile-id>/` (default profile id equals the
  engagement id), launched headed by the service on demand. `HIENA_CHROME_HEADLESS=1` runs Chrome headless for
  CI and fixture tests. The user logs in manually once; cookies and storage persist in the profile. Hiena owns
  this browser: no extension pairing or mitmproxy is needed for browser work; the personal-Chrome extension
  (phase 3) remains optional.
- Launch flags (D31): dedicated `--user-data-dir`, `--remote-debugging-pipe` (no TCP debugging port),
  `--no-first-run`, `--no-default-browser-check`, `--disable-blink-features=AutomationControlled` (natural
  `navigator.webdriver === false`), `--window-size=1440,900`, headless `--headless=new` only for tests/CI, and
  `--proxy-server=http://127.0.0.1:<port>` with `--proxy-bypass-list=<-loopback>` when the proxy capture is
  running at browser launch. Headless mode also applies a normal Chrome UA/userAgentMetadata override and
  1440x900/2x screen emulation; WebGL stays enabled. Chrome is discovered at the standard macOS location or
  `HIENA_CHROME_PATH`; a missing or incompatible Chrome fails with `browser_unavailable`.
- The service owns a small CDP client over the pipe (null-terminated JSON frames) instead of embedding
  Playwright/Puppeteer: deterministic behavior, no browser download, and exact control over which domains are
  attached and captured. The service tracks tabs in memory (`tab_*` handles); tab arguments are optional and
  default to the active tab; `browser_navigate` opens a tab when none exists. After a service restart tabs are
  gone but the profile's cookies remain.
- Tools: open/list/close tabs, navigate + history (back/forward/reload) with scope-checked redirects, snapshot
  the page into a compact text tree with element refs plus `url`/`title`, click (left/right/middle, double),
  hover, type, select, press, scroll, wait, viewport/page screenshot, and console log read. Exact contracts are
  in [tools.md](tools.md).
- Snapshot refs (`e12` style) are CDP remote-object handles into an isolated-world element array, not DOM
  attributes: snapshot/action scripts run in an isolated JavaScript world so page hooks on `document.querySelector`
  do not observe Hiena's queries and no `data-hiena-ref` or other marker reaches the DOM. Navigation, reload,
  removed nodes, or text snapshots make old refs fail with `ref_stale`; the agent re-snapshots. Hiena does not
  patch native page functions or inject main-world init scripts.
- Console capture is opt-in per tab for stealth: the CDP `Runtime` domain is not enabled by default (avoiding
  Runtime console-serialization detection); `browser_console` enables it on first use and states that capture
  starts then. `Log` domain browser log entries are always collected. Page hooks cannot detect Hiena's isolated
  world evaluations, and target pages see a normal headed Chrome profile; advanced anti-bot/CAPTCHA checks can
  still challenge the browser (manual user completion stays available).
- Network capture: attach `Network`, `Page`, `Runtime`, `Log`, and `Fetch` domains per tab. Completed requests
  become flows with source `browser`, including failures, redirect hops, and WebSocket handshakes/frames.
  Response bodies are fetched via `Network.getResponseBody`; evicted bodies set `body_unavailable`. WebSocket
  handshake flows use the HTTP-equivalent URL (`ws://` → `http://`, `wss://` → `https://`) with status 101;
  frames go to `flow_messages` via a controller callback and `flow_get` reports `wsMessageCount`.
- Navigation/subresource guard: `Fetch` pauses requests. Document requests are always scope-checked; out-of-scope
  targets fail the request and surface as `scope_denied`. Non-document requests pass through in `observe` mode;
  with `browser.subresourcePolicy: "block_outside"` they are scope-checked too, blocked with
  `BlockedByClient`, and audited as `browser_subresource_blocked` without failing the current tool call.
- Screenshots are returned as image blocks to the model and stored as artifacts. Downloads stay in the dedicated
  profile's download directory under `$HIENA_HOME` and are never opened or executed automatically.
- No JavaScript evaluation tool in phase 1. A later `browser_eval` needs a separate decision because arbitrary
  page-context script crosses trust boundaries; page scripting for authenticated replay uses the narrow
  `http_send` browser-auth path (executed in the isolated world with the tab's cookies).

### Personal Chrome (phase 3)

Chrome 136+ refuses remote debugging on the default user-data directory, and reading a personal profile's cookie
files is brittle and unsafe. Personal mode is therefore an MV3 extension in `extensions/hiena-chrome`:

- The user loads the extension in their normal Chrome profile. `hiena chrome pair [--port <n>]` starts a
  dependency-free RFC6455 WebSocket bridge on `127.0.0.1` (default port 7633) and prints a one-time pairing code
  valid for 10 minutes; the extension connects outbound with the code and receives a per-install token, stored
  hashed in `$HIENA_HOME/chrome-clients.json` (0600) and kept in `chrome.storage.local` by the extension.
- The extension has `debugger`, `storage`, and `tabs` permissions, but only sends URL/title for tabs the user
  explicitly shares from the popup. `chrome.debugger` attaches to one tab at a time with explicit user action;
  Chrome shows its debugging infobar; detaching, stopping sharing, or closing the tab ends the share.
- The service sends CDP commands over the bridge and uses the same network capture pipeline; shared tabs get the
  same `tab_*` handles as dedicated tabs. Attaching the extension backend does not launch the dedicated Chrome
  (Chrome starts lazily on the first dedicated `browser_open`). If the user detaches, calls on that handle fail
  with `tab_not_found` and the service removes the shared tab.
- Bridge state is runtime-only: pairing codes, connections, and shared tabs live in memory; paired client token
  hashes persist. `hiena chrome status` reports running state, port, paired clients, pending pairing, and shared
  tabs; `hiena chrome stop` closes the bridge and detaches shared tabs.
- No access to the profile directory, cookie database, or other tabs.

### CAPTCHA, MFA, and manual steps

Dedicated mode is headed and personal mode shares a real tab so the user can complete login, MFA, and CAPTCHA
manually. A `browser_wait({ for: { kind: "user" } })` wait lets the agent pause for human action (implemented in
phase 1 as a bounded wait; audit records it).

## 7. Flow capture, HTTP client, replay, diff

### Recon and bounded fuzzing (phase 4)

`recon_endpoints` is a read-only tool over stored response bodies: it extracts endpoints deterministically from
HTML/JS/JSON with bounded static scanning (no target JS execution, no new requests, no DNS) and marks each
candidate with rule-level `inScope` for `GET`. `hiena payload add|list|remove` manages user-owned payload sets
(CLI stdin input, bounded items, schema version 3 table `payload_sets`). `fuzz_batch` replays a stored flow once
per selected payload (url/body template with `{{payload}}`, query parameter, or header placement) through the
guarded HTTP client with manual redirects, preflights scope rules before sending, waits on `retryAfterMs` when
rate-limited, honors policy concurrency, aborts in-flight requests on cancel (flows record `cancelled`), records
every request as a `replay` flow linked to the base flow, and writes a `fuzz_batch` audit summary. It has hard
caps (default 20/max 100 requests, default 1/max 8 concurrency) and no scope/rate overrides; users can approval-gate
it in the Durable runtime. Code mode recipes live in [recipes.md](recipes.md).

### Sandboxed shell (phase 6)

`sandbox_exec` runs a command string inside a fresh container via the configured local container runtime
(`docker` by default, `HIENA_CONTAINER_RUNTIME`; image `HIENA_SANDBOX_IMAGE`, default `alpine:3.20`,
`--pull=never`) with no network (`--network none`), read-only root filesystem, all capabilities dropped,
`no-new-privileges`, pids/memory/cpu limits, a noexec/nosuid `/tmp` tmpfs, host uid/gid mapping, minimal
`HOME=/tmp`, and only the per-engagement `sandbox/` workspace mounted read-write at `/work`. Host env, Hiena home,
engagement DB, Chrome profiles, proxy CA, and Keychain are not mounted or passed. The runner spawns the runtime
with an argv vector (never a host shell), caps stdout/stderr at 64 KiB each, defaults to 30 s (max 120 s), and on
timeout/abort kills the client and best-effort `rm -f` the container. Missing runtime/daemon/image returns
`sandbox_unavailable`; there is no unsandboxed fallback. Results are bounded and audited as `sandbox_exec`. Strict
mode is engagement meta `strict_mode` (`hiena strict on|off|status`, audit `strict_mode_changed`): the Pi extension
restricts active tools to Hiena tools on session start, and the standalone runtime configures its root tool list
explicitly to Hiena tools + `subagent`. Exact residual risks are in [security-review.md](security-review.md).

### Flow store

All captures become flows in one table with `source`:

| Source | Origin |
| --- | --- |
| `browser` | CDP `Network` capture from dedicated or shared tabs |
| `proxy` | mitmproxy addon events |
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

- `mitmdump` from the user's installation (Homebrew, pipx, or a Python venv; verified with 12.3.2) is resolved
  from `HIENA_MITMDUMP_PATH` or `PATH`; the service does not manage Python environments. It runs per engagement
  as a child of the service with `--quiet --listen-host 127.0.0.1 --listen-port <port> --set
  confdir=$HIENA_HOME/proxy-conf --scripts packages/hiena-core/sidecars/mitmproxy/addon.py`. State is
  runtime-only (default port 8080); the model cannot start/stop the proxy or change its port, only the CLI's
  control actions can (`proxy_start`/`proxy_stop`/`proxy_status`).
- The addon streams NDJSON envelopes to a service unix socket (`run/px-<engagement-suffix>.sock`, mode `0600`;
  the short name stays under macOS's 104-byte socket path limit) after a `hello` version handshake: completed
  flows with request/response (`flow`), WebSocket handshakes (`ws_open`) and frames (`ws_message`), and periodic
  cumulative drop stats (`stats`). Bodies above the capture cap are truncated and flagged; the addon uses a
  bounded queue (256 entries) on a background sender thread, counts drops instead of blocking the proxy, and the
  service audits `capture_dropped` as the counter grows. A proxy crash is audited (`proxy_exited`) and does not
  take the service down; a later `proxy_start` relaunches it.
- The CA is generated into `$HIENA_HOME/proxy-conf` (`0700`) on first proxy start or on demand (`proxy_ensure_ca`,
  used by `hiena proxy trust-ca`/`proxy_status`). `hiena proxy trust-ca` prints the certificate's SHA-256
  fingerprint and certificate path, then runs `security add-trusted-cert -r trustRoot -k <login keychain> <cert>`
  (macOS user trust; may prompt for authentication); `hiena proxy untrust-ca` removes trust with
  `security remove-trusted-cert` when currently trusted. `proxy_status.ca.trusted` comes from
  `security verify-cert`. Nothing auto-trusts a CA; the CA key never leaves the confdir and is never returned by
  a tool. Both actions are audited (`ca_trusted`, `ca_untrusted`, actor `user`).
- The dedicated browser uses the proxy via `--proxy-server=http://127.0.0.1:<port>` and
  `--proxy-bypass-list=<-loopback>` (no implicit loopback bypass) when the proxy is running at browser launch;
  other apps are not routed automatically. Toggling the proxy does not relaunch an already open browser, so the
  browser is restarted (CLI) to pick up the new setting. `proxy_status` is read-only and reports availability,
  running state, address, captured/dropped counts, and CA trust.
- Scope remains enforced on Hiena's active tools (`http_send`, `flow_replay`, browser navigations and, under
  `block_outside`, subresources). The proxy itself is passive capture; strict out-of-scope blocking at the proxy
  remains a later option.
- `hiena gc` (service control action `gc`, actor `user`, audited) deletes artifacts not referenced by any flow,
  WebSocket message, or evidence record, along with their `artifacts` rows, and reports removed count/bytes.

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
  `finding_verify` should be preferred over hand-rolled verification loops. Phase 4 adds runnable recipes in
  [recipes.md](recipes.md) (`recon_endpoints` then probe, bounded `fuzz_batch`), executed offline by the test
  suite against a local fixture server.
- Research tool: `knowledge_grabber` searches a bounded curated knowledge library (source-attributed OWASP,
  WSTG/API/ASVS/cheat sheets, CWE/CAPEC mapping, disclosure guidance, and bug-class cards including creative
  checks) and can query allowlisted public CVE.org/CWE/CAPEC/KEV/OSV/EPSS endpoints with no caller-supplied URL,
  public-DNS-only checks, bounded responses, and `tool_call`/`knowledge_lookup` audit. Pi and Durable
  instructions direct the agent to research first and think creatively when standard checks fail (D30).

## 10. Agent runtime and orchestration

- **Phase 1-2**: Pi with `@pi-hiena/pi` as a package/extension; sessions, compaction, model selection, and
  tool rendering are Pi's. Instructions in the extension explain the scope rules and evidence workflow but are
  not enforcement. Scripts and reusable investigation recipes can live as Pi skills or code mode scripts.
- **Phase 3+** (implemented 2026-12-22): `apps/hiena` standalone runtime on `@earendil-works/pi-durable`. Each
  engagement maps to one Durable `Harness` stored in its `hiena.sqlite` under table prefix `durable`, with one
  root conversation; `hiena run` executes one prompt, `hiena chat` loops on stdin (`/exit` quits), and
  `hiena --help` lists the commands. Tool schemas are shared with the Pi extension (`@pi-hiena/pi/tools`), and
  each call goes through the Hiena service over its socket (`hiena-tools` extension). Approval gates are
  configured by the user only (`hiena approval show|set|clear`, persisted in engagement meta `approval_tools`,
  default empty, `"*"` gates all tools); a `beforeTool` hook parks gated calls by sleeping on the
  `hiena.approval` signal (`{ allow: boolean }`) keyed by tool name and a SHA-256 digest of arguments with a 24 h
  memo deadline. The CLI prompts for each pending approval (or auto-allows with `--yes`), including gates
  rediscovered from the Durable task graph after a restart. Subagent tool allowlists remain phase 5.
  Reference patterns are in `packages/durable/README.md` and `apps/p4/docs/harness.md`; Hiena does not depend on
  Chord/p4 unless the local web inspector adopts Chord's web client.
- **Phase 5** (implemented 2026-12-22): role separation through Durable subagent allowlists (D22). The
  runtime-only `subagent(role, task)` tool on the lead conversation creates a task-owned child conversation
  configured in the creation commit with a fixed tool subset and role instructions, without the `subagent`
  extension (no recursive delegation). `recon` gets read-only tools (`scope_status`, flow reads/diff/messages,
  `proxy_status`, `recon_endpoints`, `evidence_list`, `finding_get`/`list`); `web` gets `scope_status`, the
  browser tools, `http_send`, flow reads/replay/diff/messages, `proxy_status`, `recon_endpoints`, `evidence_save`/
  `list`, and `finding_create`/`update`/`get`/`list`; `validator` gets the read tools plus `finding_verify` only.
  Only `validator` and the lead can produce verified findings; the lead keeps all Hiena tools plus `subagent`.
  The approval `beforeTool` hook extension is selected in every child, so configured approval gates apply to
  child tool calls too. Child conversation IDs are reported in tool details; failed/unavailable tools are
  rejected by Durable before reaching the service. Reports are user CLI exports (D22).

## 11. Web inspector and desktop shell

Phase 3 adds a local read-only inspector (flows, evidence, findings) served on loopback with a per-run token,
like p2/p4's sign-in pattern, to browse what the agent captured and produced. Implementation: a dependency-free
Node HTTP server in `packages/hiena-core/src/inspector/inspector.ts` bound to `127.0.0.1` only (default port
8787, port 0 allowed), started/stopped with `hiena inspector [start] [--port <n>] | stop | status` (control
actions `inspector_start`/`inspector_stop`/`inspector_status`; stopped automatically on engagement switch or
service close). The token is 32 random bytes generated per run; the printed URL includes `?token=`, which sets an
HttpOnly, SameSite=Strict cookie, and `/api/*` also accepts `Authorization: Bearer` or the cookie. Every response
uses the redacting presenter (flows, findings, evidence; bodies capped/truncated). A vanilla HTML app renders the
data with `textContent` (no innerHTML). Only `GET`/`HEAD` are accepted; mutations stay in CLI or agent tools, and
scope edits remain CLI-only. `/health` is unauthenticated; everything else requires the token. Tauri desktop
shell is deferred (D24); CLI plus this loopback inspector cover the workflow until a packaged GUI is justified, and
any future shell must be a thin window over the same local service API with signing/notarization.

## 12. Lifecycle, failure, and performance

- Service owns child processes: dedicated Chrome and mitmproxy. On clean exit it terminates children; on crash,
  the OS cleans up its children, and the socket/lock are reclaimed at next start (stale lock check). SQLite WAL
  recovery keeps committed flows/evidence/findings/audit.
- Failure mapping: missing Chrome/pipe failure → `browser_unavailable`; disconnected shared tab / extension
  offline → `tab_not_found` or `browser_unavailable`; missing `mitmdump` → `proxy_status.available: false` and
  proxy actions `proxy_unavailable`; missing container runtime/daemon/image → `sandbox_unavailable` (never a
  host-shell fallback); artifact write failure marks the flow body missing and records an audit entry; store
  write failure fails the tool call (no silent success).
- Single writer for SQLite; WAL allows read tools concurrently; capture batch commits keep write latency low.
  Targets: tool dispatch overhead under 10 ms excluding network/browser/disk, flow search p95 under 50 ms at
  100k flows with indexed filters, browser snapshot under 200 ms on ordinary pages. `npm run bench:flow-search`
  in `packages/hiena-core` measures 100k-row flow-search p50/p95 for recent/host/status/composite/urlText/source
  filters (composite indexes `(response_status|source|request_method, started_at DESC, id DESC)`); local runs stay
  well under the 50 ms p95 budget. Browser snapshot budget remains to be measured with a dedicated bench.
- Storage is never pruned automatically. Engagements are deleted by user CLI; `hiena gc` removes artifacts
  unreferenced by any flow, WebSocket message, or evidence record.

## 13. Open questions

These are explicitly undecided; resolve in the named phase and log the decision in [decisions.md](decisions.md):

1. `browser_eval` (page-context JS execution): ever, and with what restrictions? (phase 3+)
2. Strict out-of-scope egress blocking at the proxy itself (beyond Hiena's active tools and browser subresource
   policy). (later phase)
3. Web inspector stack: plain server + React vs Chord web client. **Resolved (D17):** dependency-free Node server
   and vanilla HTML/JS page; no React or Chord dependency.
4. Standalone session runtime details on Durable: how sessions map to engagements and how approval gates are
   surfaced in CLI/TUI. **Resolved (D15):** one root conversation per engagement in the engagement DB; approval
   list is user-managed engagement meta, gates park on a Durable signal, and the CLI prompts on pending gates.
5. Exact path-canonicalization edge cases for scope matching (encoded slashes, dot segments, trailing dots in
   hostnames) are pinned by implementation tests before phase 1 ships.
6. Report formats for export (Markdown/JSON/HTML) and whether reports embed raw request/response or redacted
   views. (phase 5) **Resolved (D22):** Markdown (default) and JSON from one report document; redacted headers and
   bounded body previews by default, raw headers/stored bodies only with explicit CLI `hiena export --raw`
   (actor user, audited).
7. Retention defaults and automatic pruning policy (`hiena gc` exists on demand). (later phase)
8. Whether Pi's built-in `bash` should be offered in the default Hiena profile or only with isolation (phase 6).
   **Resolved (D23):** Pi built-ins are user/Pi configuration outside Hiena; strict mode filters active tools to
   Hiena's tools (no built-in shell/file tools) and Hiena itself only offers the network-none container
   `sandbox_exec`.
