# Hiena decisions

Decision log for the `pi-hiena` fork. Later entries supersede earlier ones; when a decision changes, update the
affected docs in the same change. Dates are 2026-12-21 unless noted.

## D1 — Fork layout and upstream policy

**Status:** accepted.

**Context:** The fork starts as a clean copy of the Pi monorepo (baseline `d974c3f45`, packages `1.10.0`). The
repo is large (coding-agent, TUI, Chord, Durable, p2, p4) and maintaining a permanent fork of everything is
expensive.

**Decision:** Keep upstream packages unchanged. Add fork work under new workspace paths with a `@pi-hiena`
scope: `packages/hiena-core` (`@pi-hiena/core`), `packages/hiena-pi` (`@pi-hiena/pi`), `apps/hiena`
(`@pi-hiena/hiena`, binary `hiena`), `extensions/hiena-chrome`, and `docs/hiena`. Upstream packages may change
only when an integration need or bug fix requires it: keep the patch minimal, explain it in the commit, and
record the deviation in this log. Do not rename or restructure upstream packages.

**Consequences:** upstream merges stay tractable; Hiena code follows the repo's TypeScript, check, and test
rules; fork identity lives in new packages and docs, not in renamed upstream packages.

## D2 — Foundation: Pi extension first, Durable standalone later

**Status:** accepted.

**Context:** Options were forking/stripping `pi-coding-agent`, starting from `pi-agent-core`, using
`pi-durable`/`pi-chord` app patterns (p4), or building a new runtime. The agent loop, providers, sessions,
compaction, extension API, code mode, and Durable primitives already exist.

**Decision:** Phase 1 ships `@pi-hiena/pi`, a Pi extension package, backed by a separate service in
`@pi-hiena/core`. Phase 3 adds a standalone `apps/hiena` runtime on `@earendil-works/pi-durable` for durable
sessions, approval gates, and subagent allowlists. Do not strip or fork `pi-coding-agent` for security tooling.
Do not depend on Chord/p4 in phase 1; reuse those patterns only when the web inspector needs them.

**Consequences:** fastest path to an agent that can test; no upstream agent-core changes; standalone app reuses
the same service and tools later.

## D3 — Separate Hiena service as the enforcement and storage owner

**Status:** accepted.

**Context:** An in-process extension has the same OS permissions as Pi, and its code runs next to the model's
tool arguments. Scope, audit, redaction, and finding verification must be hard to bypass and shared across
sessions.

**Decision:** One service per `HIENA_HOME` (`run/hiena.sock`, mode `0600`, inside a `0700` directory) owns the
engagement store, scope engine, browser, proxy supervisor, HTTP client, evidence/findings/validations, and
audit. The Pi extension holds no policy state, no store connection, no credentials; it forwards calls over NDJSON
with cancellation. No TCP listener for the service in phase 1.

**Consequences:** extra process to start (auto-started by the adapter, singleton lock); service is the only
SQLite writer; CLI and future web inspector share it; same-OS-user processes remain inside the trust boundary
(see [security.md](security.md)).

## D4 — Scope is enforced by the service, deny-wins, user-mutated only

**Status:** accepted.

**Context:** Bug-hunting agents browse attacker-controlled content; system-prompt rules are not enforcement.
The model must not be able to widen its own authorization.

**Decision:** Scope is a versioned policy of host/scheme/port/path/method matchers (no regex), deny-wins,
default-deny, with rate/concurrency limits and private-address blocking. Every active action checks scope in
the service, including each redirect hop and the resolved address; DNS is resolved before connect and pinned for
that attempt. Safe methods (`GET`, `HEAD`, `OPTIONS`) are the default method set; state-changing methods must be
explicitly listed by the user. Scope changes are CLI-only and audited; tools can only read `scope_status`.
Blocked actions send nothing and are audited.

**Consequences:** scope is an authorization boundary for Hiena-mediated actions, not an OS firewall; shell/bash
tools remain outside it until phase 6. Users must configure write methods deliberately.

## D5 — Browser: dedicated Chrome profile over CDP pipe; personal Chrome via MV3 extension

**Status:** accepted.

**Context:** Chrome 136+ refuses remote debugging on the default user-data directory; extracting/decrypting a
personal profile's cookies is brittle and risky. Agents need real authenticated sessions and visible login
flows (MFA/CAPTCHA).

**Decision:** Default is a headed dedicated Chrome profile per engagement under `$HIENA_HOME/profiles`, launched
by the service with `--remote-debugging-pipe` (no TCP debugging port), using a small in-repo CDP client (no
Playwright/Puppeteer dependency). Network capture via CDP `Network` feeds the flow store. Personal Chrome mode
(phase 3) is an MV3 extension that attaches `chrome.debugger` only to tabs the user explicitly shares, over a
paired loopback WebSocket; it never touches profile files or unshared tabs.

**Consequences:** login/MFA done manually in a visible window; cookies stay inside Chrome and are never exported
to the model; no browser automation dependency; personal mode has a per-tab consent step and Chrome's debugging
infobar.

## D6 — Direct CDP capture first; mitmproxy sidecar second

**Status:** accepted.

**Context:** CDP `Network` observes browser traffic without a CA or TLS interception; a proxy is needed for
non-browser clients and full interception/replay capture. mitmproxy is the chosen proxy engine.

**Decision:** Phase 1 captures browser traffic via CDP and Hiena's HTTP client; flow store, replay, and diff do
not wait for the proxy. Phase 2 adds a `mitmproxy` sidecar (user-installed, version-checked) with an in-repo
Python addon streaming NDJSON over a unix socket (0600) to the service. Proxy binds loopback only; CA lives in a
`0700` confdir and is trusted only by explicit CLI command with user authentication. Addon queues are bounded
and drop with counters instead of stalling traffic.

**Consequences:** MVP avoids CA setup; TLS interception is opt-in and reversible; Python is confined to the
sidecar; XHR/replay still needs the same flow schema.

## D7 — Secrets stay out of model context; fixed redaction

**Status:** accepted.

**Context:** Prompt-injected pages can try to read cookies/tokens; tool outputs and logs are model-visible and
often stored.

**Decision:** Fixed redaction of `cookie`, `set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`,
`x-auth-token` header values on every model-visible path; no tool argument disables it; users may add header
names per engagement. Cookies/authorization stay in Chrome or in stored raw request data on disk; raw replay
inherits them server-side and allows set/remove by name without revealing values. Credential profiles (phase 3)
live in the macOS Keychain and inject at send time; the model sees only profile names. Errors and audit args go
through the same redactor. No model tool fetches raw secrets or CA keys.

**Consequences:** some testing needs model-visible tokens (those come from target responses, not session
storage); export `--raw` is CLI-only and audited.

## D8 — Evidence-first findings; verified requires deterministic validation

**Status:** accepted.

**Context:** LLM-claimed vulnerabilities are noisy; "verified" must mean something reproducible.

**Decision:** Evidence is immutable and references flows/artifacts. Finding statuses are `hypothesis`,
`reproduced`, `verified`, `rejected`. The model may set hypothesis/reproduced/rejected via `finding_update`
(reproduced requires evidence). Only `finding_verify` sets `verified`: it performs a fresh scope-checked replay
of the reproducer flow and evaluates a fixed deterministic predicate (`status`, `header_contains`,
`body_contains`, `json_equals`), storing a `val_*` row and replay flow; passing sets verified, failing leaves
status unchanged. User CLI overrides are allowed and audited with actor `user`.

**Consequences:** false verified claims require a matching deterministic check; model outputs remain bounded;
users retain override power explicitly.

## D9 — UI: CLI/TUI and local web inspector; no Tauri in the MVP

**Status:** accepted.

**Context:** A Burp-like desktop app was proposed (Tauri 2 + React). The workflow and data formats are not yet
proven; p4/p2 already demonstrate local server + web UI patterns in this repo.

**Decision:** Phase 1 ships CLI + Pi TUI integration. Phase 3 adds a loopback-only read-only web inspector with
a per-run token. A Tauri shell is reconsidered only after the workflow stabilizes and gets its own decision
entry. No Node/Python/Rust desktop stack is required for the MVP.

**Consequences:** less packaging work; UI surfaces share the service API; desktop packaging deferred.

## D10 — Model tools: snake_case names, explicit set, no privileged tools

**Status:** accepted.

**Context:** Tool names are prompt surface and code mode identifiers; a small explicit surface is easier to
audit than many overlapping tools.

**Decision:** Tools use snake_case subsystem prefixes (`browser_*`, `flow_*`, `http_send`, `evidence_*`,
`finding_*`, `scope_status`, later `proxy_*`, `recon_*`). All tools act on the active engagement; no tool
switches engagement or scope, edits audit, reveals raw secrets, starts/stops the proxy, trusts the CA, evaluates
arbitrary JS, or runs shells. Tools are available to code mode as `tools.<name>`, which is the recommended
fan-out path. Exact contracts are in [tools.md](tools.md).

**Consequences:** any new tool with security impact needs a decision entry; tool schema changes update
tools.md and tests.

## D11 — Approval gates and subagents only in the Durable runtime

**Status:** accepted.

**Context:** Durable already provides `beforeTool` hooks that can sleep on signals for approvals, subagent tool
allowlists, task graphs, and crash resume. Pi's extension model lacks durable parking.

**Decision:** Phase 1-2 rely on scope config, rate limits, and CLI-only privileged actions. Phase 3 introduces
Durable sessions with approval gates for high-impact actions; phase 5 introduces role subagents (recon read-only,
web, validator limited to verification/reads, lead orchestrating) via Durable allowlists. No subagent machinery
in the Pi extension MVP.

**Consequences:** approval UX and standalone runtime are phase 3 work, not MVP blockers; Durable remains the
source of truth for durable orchestration.

## D12 — Storage: one SQLite DB per engagement + content-addressed artifacts

**Status:** accepted.

**Context:** Flows have large bodies and metadata; evidence and audit must survive crashes; the model must never
query storage directly.

**Decision:** Per-engagement SQLite (WAL, single service writer) for flows, messages, evidence, findings,
validations, audit, scope revisions; bodies/screenshots/downloads in content-addressed SHA-256 artifact files
under the same engagement directory; raw headers in the DB, raw bodies in artifacts; all under `0700` dirs and
`0600` files. Model-facing reads go through the presenter only. Schema invariants and tables are in
[data-model.md](data-model.md).

**Consequences:** dedupe of identical bodies; simple backup by directory copy (with DB checkpoint); same-user
disk access trivially reads raw data (trust boundary documented); future engines (Cloudflare DO etc.) out of
scope.

## D13 — Upstream catalog drift test update (packages/ai)

**Status:** accepted (2026-12-22).

**Context:** `npm run check` failed in two skipped OpenRouter e2e tests (`packages/ai/test/stream.test.ts`,
`packages/ai/test/image-tool-result.test.ts`) after hydrating current model data: they referenced
`z-ai/glm-4.5v`, which the live catalog no longer contains. The hydrated model data is gitignored, so the
failure is upstream catalog drift rather than fork code.

**Decision:** Update those two test references to the current image-capable `z-ai/glm-4.6v` (label and
`getModel` call) so `npm run check` passes without touching runtime code. This is the minimal upstream-test
patch allowed by D1.

**Consequences:** the e2e tests remain skipped without `OPENROUTER_API_KEY`; no runtime behavior changes; if
upstream fixes the same drift, prefer upstream's change when reconciling.

## D14 — Phase 2 proxy: external mitmdump sidecar, runtime-only state, shared CA, short socket path

**Status:** accepted (2026-12-22).

**Context:** Phase 2 adds proxy capture and WebSocket messages. Choices were needed on how mitmproxy is
installed/owned, where its CA lives, how proxy state is controlled, and how the capture socket is addressed on
macOS (104-byte `sun_path` limit; long temp homes exceeded it).

**Decision:** Resolve a user-installed `mitmdump` from `HIENA_MITMDUMP_PATH` or PATH (verified with 12.3.2) and
spawn it per engagement bound to `127.0.0.1`; do not manage Python environments. Run proxy state in memory only
(CLI control actions `proxy_start`/`proxy_stop`/`proxy_status`/`proxy_ensure_ca`/`proxy_trust_ca`/
`proxy_untrust_ca`, args `{port?}`, default 8080), never persisted and never model-settable. Use one shared CA
confdir `$HIENA_HOME/proxy-conf`; trust/untrust are CLI-only macOS `security` commands (runner injectable in
tests) and always report the SHA-256 fingerprint and audit `ca_trusted`/`ca_untrusted`. Capture socket is
`run/px-<engagement-suffix>.sock` mode 0600; addon protocol v1 NDJSON (`hello`, `flow`, `ws_open`,
`ws_message`, `stats`) uses a background sender thread with a 256-entry queue; drops become `capture_dropped`
audit events and `proxy_status.droppedFlows`. Browser launched while the proxy runs gets `--proxy-server` plus
`--proxy-bypass-list=<-loopback>`. WebSocket frame capture and `flow_messages` (with optional `previewBytes`)
serve both CDP and proxy sources; `browser.subresourcePolicy: "block_outside"` extends the Fetch guard to
non-document requests and audits `browser_subresource_blocked`; `hiena gc` removes unreferenced artifacts.

**Consequences:** no bundled Python; proxies are per-session unless started again; one CA per HIENA_HOME (all
engagements share the mitmproxy CA); toggling the proxy does not relaunch an open browser; proxy-integration
tests skip when `mitmdump` is unavailable; strict out-of-scope blocking at the proxy itself remains deferred.

## D15 — Phase 3 standalone runtime: Durable root conversation per engagement, user-managed approval gates

**Status:** accepted (2026-12-22).

**Context:** Phase 3 needs durable conversations tied to engagements that survive agent/service restart, plus
user approval gates for configured high-impact tools on top of `@earendil-works/pi-durable`.

**Decision:** `apps/hiena/src/runtime.ts` opens one Durable `Harness` over the engagement's `hiena.sqlite` using
`openNodeSqliteStorage(file, { prefix: "durable" })` and one root conversation per engagement; model catalog
comes from `@earendil-works/pi-ai` built-in providers (`--model provider/modelId` or `HIENA_MODEL`). Hiena's
29 shared tool schemas (as of phase 4) are registered from `@pi-hiena/pi/tools` as the `hiena-tools` extension
whose executes forward to the service socket via `callServiceTool` (no policy state in the runtime); phase 5
adds the runtime-only `subagent` orchestration tool (D22). Approval gates are configured by the
user with `hiena approval set --tool <name> ...` (or `"*"`), stored as engagement meta `approval_tools` (empty by
default); the model cannot change this list. A `beforeTool` hook on `ToolTask` checks the list at call time and
parks gated calls by sleeping on the `hiena.approval` signal (`{ allow: boolean }`) keyed by
`approve:<tool>:<sha256(arguments)[0..16]>` with a 24 h memo deadline (timeout blocks). `hiena run`/`hiena chat`
use `waitForSettled`, which discovers pending approval signals from `watchTaskGraph` (so gates park/restart
correctly), prompts on stdin, and delivers `harness.signal` allow/deny; `--yes` auto-allows.

**Consequences:** no TUI yet beyond the CLI prompt loop; gated arguments are not recoverable from the task graph
after restart (the CLI asks by tool name only); approval policy is per engagement and persisted; Pi extension
mode has no approval gates (D11).

## D16 — Credential profiles in macOS Keychain via the `security` CLI

**Status:** accepted (2026-12-22).

**Context:** Secrets must not enter model context, logs, audit, or agent argv; profiles must be per engagement and
survive restarts.

**Decision:** `hiena credential add <name>` reads header input from stdin (JSON `{"headers": ...}` / pairs / lines
of `Name: value`), validates names and CR/LF, and calls service control action `credential_add`; the service
stores the secret JSON in the macOS Keychain through `/usr/bin/security` (generic password, service `hiena`,
account `<engagementId>/<name>`) and records only the name in SQLite `credential_profiles` (schema version 2).
`credential_list`/`credential_remove` operate on the active engagement; all three control actions are CLI/user-only
and audited (`credential_added`, `credential_removed`) with header names only, never values. `http_send`
`auth: { kind: "credential", name }` reads headers in the service and merges them before caller headers (caller
headers win on name collision); missing profiles return new error `credential_not_found`. `flow_replay` adds
`auth: { kind: "inherit" | "none" | "credential", name? }`: `none` and `credential` strip inherited sensitive
headers, `credential` injects the profile's headers; `credential_used` is audited with the profile name only.
Keychain runner is injectable for tests. Platform caveat: the `security` subprocess briefly receives the secret in
its own argv (same-user process list), and non-macOS systems fail Keychain operations.

**Consequences:** the model can reference a profile name but never read values; `security` remains the storage
backend (no native keychain bindings); tests use a fake runner; removing a profile removes both Keychain item and
SQLite row.

## D17 — Web inspector: dependency-free loopback Node server with per-run token and redacted API

**Status:** accepted (2026-12-22).

**Context:** Users need a local read-only view of captured flows, evidence, and findings without adding a web
framework or exposing mutations.

**Decision:** `packages/hiena-core/src/inspector/inspector.ts` serves `127.0.0.1` only (default port 8787, port 0
allowed) from the service process, started/stopped via CLI control actions `inspector_start`/`inspector_stop`/
`inspector_status` (`hiena inspector [start] [--port n] | stop | status`). Each run generates a 32-byte
base64url token printed in the URL (`/?token=...`); a valid query token sets an HttpOnly, SameSite=Strict cookie
(`hiena_inspector`), and `/api/*` accepts `Authorization: Bearer <token>`, the cookie, or the query token.
`GET /health` is unauthenticated; all other routes require auth; only `GET`/`HEAD` are accepted (`POST` returns
405). API endpoints return redacted presenter output for engagement/scope, flows, flow detail (with
`bodyLimit`), evidence, and findings. The UI is a single vanilla HTML/JS page using `textContent` (no
`innerHTML`), no React/Chord dependency. The inspector is runtime-only, stopped when the engagement switches or
the service closes, and audited (`inspector_started`/`inspector_stopped`).

**Consequences:** read-only by construction (no mutation routes); browser/CLI access requires the token URL;
desktop shell remains deferred.

## D18 — Personal Chrome bridge: dependency-free loopback WebSocket, hashed install tokens, shared-tab handles

**Status:** accepted (2026-12-22).

**Context:** Personal Chrome cannot be driven via remote debugging on the default profile; users must explicitly
share individual tabs while unshared tabs stay private.

**Decision:** `ExtensionBridge` (`packages/hiena-core/src/browser/extension-bridge.ts`) runs a dependency-free
RFC6455 server (`ws-server.ts`) on `127.0.0.1` (default port 7633). `chrome_pair` creates a one-time
alphanumeric pairing code valid 10 minutes and returns the URL and expiry; the extension connects outbound with
the code and receives a per-install token whose SHA-256 hash is persisted in `$HIENA_HOME/chrome-clients.json`
(0600) with client name and timestamp. The MV3 extension (`extensions/hiena-chrome/`, permissions `debugger`,
`storage`, `tabs`) stores the token in `chrome.storage.local`, shares only tabs the user explicitly selects,
attaches `chrome.debugger` to those tabs alone, and sends URL/title only for shared tabs; unshared tabs' URLs
never leave the extension. Shared tabs are registered in the browser controller as `tab_*` handles over an
extension transport, with CDP commands/events relayed through the bridge and the same network capture pipeline;
detach/close/stop-sharing removes the handle (subsequent calls fail `tab_not_found`). The browser controller now
attaches lazily (`BrowserController.attach`) so opening the bridge does not launch dedicated Chrome; the
dedicated Chrome still starts on the first dedicated `browser_open`. Bridge/pairing/shared-tab state is
runtime-only; tokens persist. Control actions `chrome_pair`/`chrome_status`/`chrome_stop` are CLI-only and
audited (`chrome_pair_code_created`, `chrome_bridge_stopped`).

**Consequences:** personal mode requires loading an unpacked extension and clicking share per tab; Chrome shows
its debugging infobar; DevTools being open on a tab may block attach (reported as a tool/bridge error).

## D19 — Phase 4 recon: deterministic static endpoint extraction with rule-level scope marking

**Status:** accepted (2026-12-22).

**Context:** Phase 4 adds `recon_endpoints`: extracting endpoint candidates from already captured response bodies
without executing target JavaScript or sending new requests, and telling the model which candidates are worth
probing.

**Decision:** Add a pure extractor in `packages/hiena-core/src/recon/extract.ts` (no DOM or JS engine
dependencies) over stored response bodies of explicitly named flows or the most recent flows with response
bodies. Supported inputs are HTML (URL-bearing attributes plus inline text/script strings), JavaScript (quoted
string literals and bare absolute URLs), and JSON (recursively visited string values; malformed JSON falls back to
text scanning). Parse work is bounded: per-body bytes (256 KiB), whole-call scan bytes (2 MiB), quoted string
length, flow count (100 explicit ids, 50 recent flows), and candidate count; hitting a bound sets `truncated`.
Candidates are resolved against the source flow's request URL, normalized with the existing URL normalizer
(no fragments, http/https only, no embedded credentials), deduplicated with `sourceFlows` sorted, and returned
sorted by URL. `inScope` is computed with the scope rule engine for `GET` (deny-wins, safe method, scheme/port/
path rules) plus literal private-address classification; DNS is not resolved during extraction because probing
performs the full DNS/private-address check in the service before sending. No target JS is evaluated and no
network I/O occurs. The tool is read-only (`recon_endpoints`, `{ flowIds?, limit? }`), audited via the normal
`tool_call` event.

**Consequences:** the model gets deterministic, deduplicated endpoint candidates offline; `inScope` is a
rule-level hint, not authorization: `http_send`/`fuzz_batch` still enforce full scope and rate limits per request.
Static extraction misses dynamically constructed URLs; `browser_eval` remains out of scope.

## D20 — Phase 4 bounded fuzzing: CLI-owned payload sets, `fuzz_batch` tool with guarded per-request scope and cancel

**Status:** accepted (2026-12-22).

**Context:** Phase 4 needs a bounded intruder/fuzz capability that records every request as a flow, never leaves
scope, respects rate/concurrency limits, and stops on cancel. Exposing arbitrary payload lists to the model is
unnecessary when payload sets can be user-owned.

**Decision:** Payload sets are created and managed by the user through the CLI (`hiena payload add <name>` reading
a JSON string array or one payload per line from stdin, `list`, `remove`), stored in the new SQLite table
`payload_sets` (schema version 3), validated (name pattern, non-empty items, no CR/LF, max 2048 chars each, max
500 items, max 256 KiB input), and audited (`payload_set_added`/`payload_set_removed` with name and count only).
The model can only reference a set by name; missing sets return `payload_not_found`. The capability is exposed as
one tool, `fuzz_batch`: given a base flow id, a user-owned payload set name, and one placement (`url` or `body`
template containing `{{payload}}`, `query` parameter name, or `header` name), it replays the stored request raw
(inheriting stored headers/body like `flow_replay`) once per selected payload, capped by `limit` (default 20,
max 100) and `concurrency` (default 1, max 8, also bounded by the scope policy's `maxConcurrent`). Every request
goes through the service's scope check and rate limiter (`admitAction`); rate-limit responses wait on
`retryAfterMs` with cancellation support instead of failing the batch, and URL templates are preflighted against
the scope rules before any request is sent so an out-of-scope payload cannot cause partial sends. Each request is
recorded as a `replay` flow linked to the base flow with `network_request` audit, network errors included;
cancellation aborts in-flight HTTP requests (recorded with error code `cancelled`), stops scheduling, and returns
partial results with `cancelled: true`. Redirects are manual only (no chain amplification). The batch writes a
`fuzz_batch` audit summary (base flow, set name, selected/attempted counts, cancelled). Explicit approval
semantics: payload sets are user-created CLI state, `fuzz_batch` runs only with an existing set, and users can gate
it in the standalone Durable runtime with `hiena approval set --tool fuzz_batch` (or `"*"`); the tool has no scope
or rate-limit overrides and is never allowed to mutate scope, credentials, or findings directly.

**Consequences:** payload content is bounded and CLI-owned; fuzzing volume is capped by the tool limits and the
engagement rate limits; cancellation can leave a flow with `error_code = cancelled`; code mode can orchestrate
recon/fuzz with the same enforcement; richer intruder features (multiple positions, payload processors) remain out
of phase 4.

## D21 — Human-in-the-loop E2E acceptance is a dedicated final phase

**Status:** accepted (2026-12-22).

**Context:** Some acceptance checks need a human at the machine: loading an unpacked MV3 extension in personal
Chrome and clicking share/detach, completing real login/MFA/CAPTCHA flows, trusting the mitmproxy CA with macOS
authentication, and running the standalone runtime against a real model provider. Automating these in the normal
test suite is brittle and would gate development on environment and credentials.

**Decision:** Defer all human-touch end-to-end checks to a dedicated final phase (Phase 7 in
[roadmap.md](roadmap.md#phase-7-human-in-the-loop-e2e-acceptance)) with a written manual script and evidence
checklist. Phases 1-6 ship with automated unit/integration tests and local fixture/Chrome-headless/WebSocket-test
coverage; manual checks already noted in phase status (Phase 3 extension smoke in Chrome, `hiena run` with a real
provider) are tracked in Phase 7 rather than blocking earlier phases.

**Consequences:** automated suites stay hermetic and offline; release claims depend on Phase 7 completing the
manual script; roadmap phases after 3 are not blocked on a human or paid provider.

## D22 — Phase 5 roles, report export formats, and raw-export boundary

**Status:** accepted (2026-12-22).

**Context:** Phase 5 adds Durable subagent roles with enforced tool allowlists, approval-gate integration, and a
report generator. Open question 6 of design.md asks for report formats and whether raw request/response data is
embedded.

**Decision:** The standalone runtime installs a `subagent` tool available to the lead agent; model-supplied role
names choose one of three fixed child roles (`recon`, `web`, `validator`). Each child is a task-owned Durable
conversation configured at creation with an explicit allowlist of Hiena tool registrations and without the
`subagent` extension (no recursive delegation): `recon` gets read-only tools (`scope_status`, `flow_search`,
`flow_get`, `flow_diff`, `flow_messages`, `proxy_status`, `recon_endpoints`, `evidence_list`, `finding_get`,
`finding_list`); `web` gets `scope_status`, the browser tools, `http_send`, `flow_search`/`flow_get`/`flow_replay`/`flow_diff`/
`flow_messages`, `proxy_status`, `recon_endpoints`, `evidence_save`, `evidence_list`, `finding_create`/`_update`/
`_get`/`_list`; `validator` gets the read tools plus `finding_verify` only. The lead conversation has all Hiena
tools plus `subagent`. `finding_verify` is therefore available only to `validator` and the lead; `recon` and `web`
cannot verify findings. The existing `beforeTool` approval hook is installed in every child conversation, so user
allow/deny gates (including gating `subagent`, `finding_verify`, or any tool) apply uniformly. Role instructions
describe each role's boundaries but enforcement is the configured tool list. Child answers are returned as text;
child conversations are linked by task ownership and visible in the task graph.

Reports are user-driven CLI exports (`hiena export [--format markdown|json] [--raw] [--out <basename>] [--finding <id>...]`),
served by a user-only service control action `report_export` and audited as `export` (actor `user`, detail includes
format/raw/counts). Markdown is the human-readable default and JSON is the machine-readable format; both derive
from one report document containing engagement metadata, findings (with validation records), evidence, referenced
flows, and referenced artifact metadata. Default exports redact sensitive headers through the fixed redactor and
bounded body previews; `--raw` is the only path that embeds raw headers and stored bodies (text as UTF-8, binary
as base64, with stored-truncation flags) and requires the explicit CLI flag. Report files are written atomically
under `exports/` with mode `0600`; `--out` accepts only a safe basename. No model tool exports reports or returns
raw data.

**Consequences:** verification privilege is enforced by Durable's per-conversation tool list (tested); web and
recon subagents can be delegated browser/recon work without gaining `finding_verify`; reports are Markdown/JSON
only (no HTML in phase 5); raw exports are explicit, audited, and stay in the user's engagement directory.
