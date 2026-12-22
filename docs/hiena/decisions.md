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
that attempt. Method defaults were later changed by D28: allow rules that omit `methods` now match any HTTP
method unless the rule lists methods explicitly. Scope changes are CLI-only and audited; tools can only read `scope_status`.
Blocked actions send nothing and are audited.

**Consequences:** scope is an authorization boundary for Hiena-mediated actions, not an OS firewall; shell/bash
tools remain outside it until phase 6. Users can still restrict methods explicitly; D28 changed the omitted-method
default to any method at the user's request.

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

## D23 — Phase 6 isolation: network-none container sandbox, strict engagement profile, residual risks

**Status:** accepted (2026-12-22).

**Context:** Arbitrary shell commands run by an agent can bypass Hiena's scope engine (curl, Python sockets, DNS,
etc.). Phase 6 adds a sandboxed/remote execution option for untrusted work and a strict profile with no
unsandboxed bash/file tools. macOS has no supported `sandbox-exec` isolation guarantee, so isolation must be a
separate container/VM boundary; on macOS the practical local runner is a container runtime.

**Decision:** Add a local container sandbox runner (`packages/hiena-core/src/sandbox/runner.ts`) invoked by the
model tool `sandbox_exec` (shared tool catalog; 34 tools after `knowledge_grabber` and the D31 browser tools). The runner uses the user-installed `docker` CLI
(override `HIENA_CONTAINER_RUNTIME`) with a locally available image (default `alpine:3.20`, override
`HIENA_SANDBOX_IMAGE`) and `--pull=never` so it never pulls images from the network. Each command runs as
`sh -lc <command>` inside a fresh container with: `--network none` (no egress at all; the canary listener test
asserts zero connections), read-only root filesystem, `--cap-drop ALL`, `--security-opt no-new-privileges`,
`--pids-limit 128`, `--memory 256m`, `--cpus 1`, a noexec/nosuid 64 MiB `/tmp` tmpfs, a minimal `HOME=/tmp`,
host uid/gid user mapping where available, and a bind mount of only the per-engagement workspace
`$HIENA_HOME/engagements/<id>/sandbox/` (0700) at `/work`. Host env vars, Hiena home, engagement DB, Chrome
profiles, proxy CA, and Keychain are not mounted or passed. The command is passed as container argv (never a host
shell); stdout/stderr are captured with a 64 KiB cap per stream; command timeout defaults to 30 s (max 120 s);
timeout/cancel kills the container (`docker rm -f` fallback) and records timeout/cancelled flags. Missing container
runtime/daemon/image fails with `sandbox_unavailable`; there is no unsandboxed fallback. `sandbox_exec` results
are bounded and audited (`sandbox_exec` summary: exit code, timeout/cancel, duration, image, output sizes).

Strict profile: engagement meta `strict_mode` (store getter/setter, CLI `hiena strict on|off|status`, control
actions `strict_get`/`strict_set` audited `strict_mode_changed`). When enabled, `@pi-hiena/pi` checks `strict_get`
on `session_start` and restricts Pi's active tools to the Hiena tool names (removing built-in `bash`/`read`/
`write`/`edit`/MCP/codemode exposure); the Pi command line also documents `--no-builtin-tools --no-mcp` as defense
in depth. The standalone Durable runtime takes `strict` and configures the root conversation's tool list explicitly
to Hiena tools + `subagent` (it already has no host shell/file tools; only `sandbox_exec`). Subagent roles inherit
the same service tools; strict mode does not add unsandboxed tools.

Expected residual risks are documented in `docs/hiena/security-review.md`: the container shares the host kernel and
depends on the container runtime/daemon (a same-user attacker or container-escape vulnerability breaks isolation);
the sandbox workspace is writable and can consume host disk; the sandbox uses a user-chosen image whose contents
are trusted by the user; no-network means in-scope network work must still go through Hiena's scope-checked tools;
Pi's strict tool filter removes built-in tools from model exposure but does not prevent a malicious separately
loaded extension from running code in the Pi process.

**Consequences:** sandbox canary integration test runs only when a Docker daemon and the configured image are
available (skips clearly otherwise; unit tests cover runner flags/validation/caps/timeout/cancel/audit with an
injectable runner); the tool cannot reach out-of-scope hosts because it has no network; phase 7 covers human-run
packaging checks.

## D24 — Desktop shell: no Tauri app in phase 6

**Status:** accepted (2026-12-22).

**Context:** The roadmap lists an optional signed/notarized desktop shell (Tauri) with a decision recorded.

**Decision:** Defer a Tauri desktop shell. The CLI plus loopback read-only web inspector cover the user workflow,
and a signed/notarized app would add a separate toolchain and release process without proven demand. Revisit only
if users need a packaged GUI beyond the browser inspector; then it must be a thin window over the same local
service API, with code signing/notarization and the same loopback/token auth, recorded in a new decision.

**Consequences:** no Tauri dependency or signing pipeline in this phase; packaging/notarization remains a future
task and phase 7 covers manual CLI/web behavior.

## D25 — AI-assisted scope onboarding from a pasted bounty prompt (user-confirmed, not a model tool)

**Status:** accepted (2026-12-22).

**Context:** Users want to paste a bug-bounty brief (details + scope text) into Pi and have Hiena record the
targets before the agent starts. Letting the model call a scope-mutation tool would break D4/security.md: a
prompt-injected page or model error could widen its own authorization.

**Decision:** Keep scope user-mutated only. Add deterministic extraction in `@pi-hiena/core`
(`scope/inputs.ts`, `extractScopeTargetsFromText`) and a trusted Pi extension user-input handler: when the active
engagement has no allow rules, interactive user input pasted into Pi is scanned for URLs, wildcard hosts, IPs,
and domains; candidates open in an editor for the user to remove/edit; saving commits allow rules through
user-only service control action `scope_add_allow` (audit `scope_revision_created`, actor `user`, note
`pi: scope from user prompt`). Private/local hosts trigger an explicit `confirm` before enabling
`allowPrivateAddresses`. A `/hiena-scope [targets|show]` user command provides the same action later. The model
never receives a scope-mutation tool; `scope_status` remains read-only; the input hook skips extension-injected
messages and slash commands. `pihiena` no longer prompts for scope at startup: it creates/uses the engagement and
launches Pi directly, printing a hint that the first prompt will propose scope targets (or `--scope` can still
pre-seed rules non-interactively).

**Consequences:** pasted prompt text is user input (not target page content), extraction is deterministic and
requires user edit/confirm; scope changes stay user-audited and cannot be driven by the model; `/hiena-scope`
covers later additions; `pihiena --scope` remains for scripts/automation.

## D26 — Hiena TUI branding, update-notice suppression, isolated agent dir, and legacy Pi detach

**Status:** accepted (2026-12-23).

**Context:** `pihiena` launched upstream Pi with the default `~/.pi/agent` profile, so the TUI showed the Pi
logo/wordmark, Pi version and update notices, the user's full `~/.agents/skills` list as startup resources, and
Pi's first-run/update UI. The user wants the interactive entry point branded as Hiena, free of Pi update notices,
and detached from the old Pi installation.

**Decision:** Keep the upstream patch minimal and use Pi's extension UI APIs for presentation:
- `pihiena` passes `--agent-dir $HIENA_HOME/agent` (so Pi never reads or writes `~/.pi/agent`) and sets
  `PI_SKIP_VERSION_CHECK=1`, `PI_APP_TITLE=Hiena`, and `HIENA_HOME` for the child process. The strict default
  launch adds `--no-skills`; `--with-builtin-tools` keeps Pi's built-in tools/extensions and its normal skill
  behavior.
- `apps/hiena/src/agent-config.ts` prepares `$HIENA_HOME/agent` (mode 0700): writes the Hiena themes
  (`hiena-dark.json`, `hiena-light.json`) and seeds `settings.json` with `theme: "hiena-light/hiena-dark"` and
  `quietStartup: "header"` (hides the startup resource listing while keeping the Hiena header). On first
  preparation it copies provider auth (`auth.json`), custom models (`models.json`), and whitelisted model
  defaults (`defaultProvider`, `defaultModel`, `defaultThinkingLevel`, `modelThinkingLevels`) from `~/.pi/agent`
  only when the target key/file is missing. Files are written atomically with mode 0600; values are never
  printed, logged, or passed to the model. The launcher never deletes the legacy directory itself; the old
  `~/.pi` config is unused once this profile exists and can be removed by the user.
- `@pi-hiena/pi` installs a Hiena-branded header (`ctx.ui.setHeader`), footer status line (`ctx.ui.setStatus`),
  terminal title, working message, and hidden-thinking label on `session_start` and refreshes the header/status
  after user-confirmed scope changes (`scope_get` control action now also returns the active engagement
  `{id, name}`). The header shows Hiena branding, engagement/scope summary, and hints; the extension does not
  change scope semantics or add model tools.
- Minimal upstream `packages/coding-agent` patches: `checkForPackageUpdates()` returns `[]` when
  `PI_SKIP_VERSION_CHECK` is set (the existing version check already honors it), removing Pi's "Update
  Available" and "Package Updates Available" startup notices in `pihiena` without touching other modes; and
  `APP_TITLE` is read as `PI_APP_TITLE || ...` so `updateTerminalTitle()` keeps the Hiena title after session
  binding/reload instead of resetting to `π`. Primary TUI tests remain upstream and are unchanged; Hiena UI
  behavior is tested in `@pi-hiena/pi`.

**Consequences:** `pihiena` shows Hiena branding, theme, engagement/scope status, and no Pi update banners; Pi
sessions and auth live under `$HIENA_HOME/agent`; legacy `~/.pi` is read only for one-way migration of missing
target files and can be deleted safely afterwards. Direct `pi` invocations keep upstream behavior except the
package-update check honors `PI_SKIP_VERSION_CHECK` and `APP_TITLE` honors `PI_APP_TITLE`.

## D27 — Pi-Hiena logo derived from Pi's MIT-licensed mark

**Status:** accepted (2026-12-23).

**Context:** The fork README hotlinked Pi's logo (`https://pi.dev/logo-auto.svg`) and used upstream Pi badges.
The user supplied a custom `pi-hiena.svg` combining the Pi mark (blue/coral/yellow) with a hyena head and a
`Pi-Hiena` wordmark on a dark rounded square, and asked to use it for the README and TUI. The repository LICENSE
is MIT (Copyright (c) 2026 Earendil Inc.) with no separate trademark policy file.

**Decision:** Copy the user-provided SVG to `docs/hiena/assets/pi-hiena.svg`, use it in the root README and
`docs/hiena/README.md`, replace the remote Pi logo and upstream badges in the root README header with the logo,
Hiena docs links, and an upstream Pi link, and keep upstream package READMEs untouched. The TUI header renders
the Pi-Hiena emblem as truecolor half-block ANSI art (`packages/hiena-pi/src/logo.ts`, 24×8 cells, sampled from
the SVG) above the `PI HIENA` brand/scope lines; terminals narrower than 28 columns get the text header only.
Keep the root MIT `LICENSE` and add explicit attribution in the READMEs and here: the logo is adapted from Pi's
logo under MIT, Copyright (c) 2026 Earendil Inc., and is Hiena fork branding rather than an official Pi mark.

**Consequences:** the fork README and TUI no longer depend on pi.dev's logo asset or terminal image protocols;
the adapted logo stays traceable to the MIT-licensed Pi mark with attribution; anyone redistributing the asset
must retain the MIT notice.

## D28 — Allow-all methods by default for allow rules (user override)

**Status:** accepted (2026-12-23).

**Context:** The user asked for actions to be "always allowed" after learning that allow rules without
`methods` matched only `GET`, `HEAD`, and `OPTIONS`. Requiring an explicit `--method` list in the CLI made
`POST`/`PUT`/`PATCH`/`DELETE` testing cumbersome from `pihiena` and `/hiena-scope`.

**Decision:** Supersede the D4/security.md method-default rule: an `allow` rule that omits `methods` now
matches any HTTP method (shown as `ANY` in the TUI side panel). Explicit `methods` lists still narrow a rule;
deny rules still win; target matching remains default-deny and user-mutated; private-address blocking, redirect
re-checks, rate limits, audit, and the no-model-scope-tool rule are unchanged. `pihiena --scope`,
`/hiena-scope`, and first-prompt scope onboarding inherit allow-all methods because they emit rules without a
`methods` filter.

**Consequences:** users can run `POST`/`DELETE`/etc. against any in-scope host without extra CLI flags, at the
accepted risk that a prompt-injected model can take state-changing actions the scope allows. Users who want
read-only behavior must list explicit methods (`hiena scope add --method GET`, or `scope set --file`).

## D29 — Fullscreen right side panel for session, scope, and live tool activity

**Status:** accepted (2026-12-23).

**Context:** The user wants the Hiena TUI to visualize what the agent is doing and summarize the active session
and scope in a right-hand side panel, while keeping upstream Pi layout changes minimal.

**Decision:** Add `ExtensionUIContext.setSidePanel(factory | undefined)` and wire it through `ExtensionRunner`,
RPC/no-op contexts, and `InteractiveMode`; `setSidePanel` is cleaned up by `resetExtensionUI` like other
extension UI. In fullscreen mode, `createChatViewport` wraps the existing transcript/dock column in a horizontal
stack with a fixed 44-column right sidebar, visible when the terminal is at least 110 columns wide and a side
panel is registered; regular/RPC modes ignore it. `@pi-hiena/pi` registers `HienaSidePanel`
(`packages/hiena-pi/src/side-panel.ts`) with SESSION (engagement, revision/counts, strict/private, model/thinking,
workdir, limits), SCOPE TARGETS (wrapped allow/deny rules; omitted methods shown as `ANY`), and ACTIVITY
(newest-first tool calls collected from `tool_execution_start`/`tool_execution_end`, with running/ok/error
symbols, labels like GET/BROWSER/RECON, safe argument summaries, and durations). State refreshes on
`session_start`, scope changes, `agent_start`/`agent_end`, model/thinking selection, and tool events. Panel
summaries never render headers, bodies, auth values, or credentials; tests assert a secret header value never
appears.

**Consequences:** `pihiena` gets a live Hiena side panel in fullscreen terminals; users on narrower terminals or
`--tui-mode regular` keep the existing single-column layout and header/status branding; the extension UI gains a
reusable side-panel hook for other extensions.

## D30 — knowledge_grabber: curated research cards and allowlisted live knowledge sources

**Status:** accepted (2026-12-23).

**Context:** The user wants the agent to research bug classes before testing (for example "how do I test XSS,
including out-of-the-box variants?") using OWASP, CVE.org, CWE/CAPEC, KEV/EPSS/OSV, MITRE ATLAS/NIST, OWASP
GenAI/Smart Contract, PortSwigger, HackTricks, PayloadsAllTheThings, and disclosure guidance, without adding
Mobile/Desktop/AI-red-team/Web3 execution tools or lab benchmarks yet.

**Decision:** Add model tool `knowledge_grabber` backed by `packages/hiena-core/src/knowledge/`:
- A bounded offline library (`library.ts`) of source-attributed cards covering methodology, OWASP Top 10
  2025/API 2023/WSTG/ASVS, CWE Top 25 2026, disclosure, web/API bug classes (XSS, SQLi/NoSQLi, SSRF, IDOR/BOLA,
  BFLA, auth/session/JWT/OAuth/CSRF/CORS/XXE/SSTI/command/path/upload/deserialization/smuggling/cache/host/race/
  business-logic/GraphQL/gRPC-WebSocket/supply-chain/misconfig), plus reference cards for LLM/Agentic/Smart
  Contract/MASVS/Electron-Tauri sources. Cards include actionable checks, creative angles, CWE/related links and
  source URLs; no lab benchmarks or domain execution tools are added.
- Allowlisted live lookups (`fetcher.ts`, `grab.ts`) for structured public sources only: CVE.org CVE Services
  API (`cveawg.mitre.org/api/cve/CVE-...`), CWE/CAPEC MITRE definition pages, CISA KEV JSON, OSV
  (`api.osv.dev/v1/vulns/...` and `/v1/query`), and FIRST EPSS (`api.first.org/data/v1/epss`). There is no
  caller-supplied URL field; the fixed endpoint allowlist is checked on every hop, HTTPS only, DNS is resolved
  and private/reserved addresses are rejected, and requests use bounded timeouts/body caps and the service's
  cancellation signal. Results are bounded summaries/links, not raw pages.
- Every call is audited as `tool_call` plus a `knowledge_lookup` event (source/mode/result count; query/id
  truncated). The tool is read-only and adds no scope/engagement mutation capability. `knowledge_grabber` is
  available to the lead and all subagent roles (`READ_TOOL_NAMES`).
- Update Pi extension instructions and standalone Durable instructions/roles to: research relevant knowledge
  first (or when stuck), turn checks into hypotheses, think creatively/out of the box (vary context, encoding,
  parser, actor, state transition, protocol/cache layer, or chain components when standard checks fail), stay in
  scope, and validate with evidence. Mobile/Desktop/AI-red-team/Web3 execution support remains future work.

**Consequences:** agents can pull focused guidance and live CVE/CWE/CAPEC/KEV/OSV/EPSS context on demand while
offline/curated cards still work without network; live endpoints are allowlisted and bounded so the tool cannot
become arbitrary SSRF or exfiltrate target data; docs record the source coverage and limits.


## D31 — Dedicated Hiena browser: no pairing needed, broader interaction, natural profile

**Status:** accepted (2026-12-23).

**Context:** The browser flow was confusing: the agent asked for personal Chrome extension pairing/sharing and
mitmproxy even though Hiena already owns a dedicated Chrome profile. The user wants Hiena to have its own browser
that the agent can drive freely (new tab, open URL, inspect, click elements, type, hover, select, navigate history,
etc.) without looking like an automation harness to target sites.

**Decision:** Keep the dedicated per-engagement Chrome profile as the default and only required agent browser (D5).
`browser_open`/`browser_navigate` start it automatically; no extension pairing, shared tab, or mitmdump is needed
for browser work. The personal-Chrome extension (D18) remains an optional user mode, not part of the model's
browser instructions.
- **Tool usability:** `tab` is optional on every browser tool and defaults to the active tab; `browser_navigate`
  opens a tab when none exists; `browser_open` always opens a new tab. Add `browser_hover`, `browser_select`
  (by option value or label), and `browser_history` (`back`/`forward`/`reload`); extend `browser_click` with
  optional `button` and `clickCount`; snapshot results include `url`/`title` and bounded `<select>` option labels
  in actionable lines. The shared catalog is now 34 tools.
- **Natural browser profile:** launch the user's installed Chrome with `--disable-blink-features=AutomationControlled`
  (verified `navigator.webdriver === false`) and a normal 1440x900 window. In headless test/CI mode only, apply a
  Chrome UA/userAgentMetadata override (no `HeadlessChrome`), a 1440x900 screen/2x DPR emulation, and keep WebGL
  enabled. Hiena's page scripts and snapshots run in an isolated JavaScript world; snapshot refs are CDP remote
  object handles with **no DOM attributes or page-visible markers** (`data-hiena-ref` is removed). Do not patch
  native page functions or inject main-world init scripts. Do not enable the CDP `Runtime` domain by default
  (avoiding the known `Runtime.enable` console-serialization detection signal); `browser_console` enables console
  API capture for that tab on first use and says capture starts then, while `Log` domain entries remain enabled.
- **Security unchanged:** scope/Fetch guard, rate limits, redaction, audit, and no-model-scope-tool rules still
  apply to all browser navigations and actions; isolated worlds only keep Hiena's own DOM queries out of page
  hooks and remove markers. There is still no arbitrary `browser_eval`, cookie/storage read, or raw secret tool;
  snapshots/console output remain untrusted target data. Page-context fetch for `http_send` browser auth and tab
  replay also runs in the isolated world with the browser's cookies.

**Consequences:** the agent can open Hiena's own browser and drive normal pages with one optional-tab flow, and
targets no longer see obvious Hiena markers or default CDP Runtime serialization; console messages before the
first `browser_console` call are not captured (reload/interact after enabling). This reduces simple automation
signals but does not guarantee bypassing advanced anti-bot fingerprinting or CAPTCHA; users can still interact
manually in the headed window for login/MFA/CAPTCHA.


## D32 — `scope_add`: model-proposed scope additions with mandatory user confirmation (Pi extension)

**Status:** accepted (2026-12-23).

**Context:** The user wanted Hiena to be able to add a missing target (for example an authorized practice
target) without stopping the agent turn, while the binding security rule is that scope is never model-settable
(D4/D25/security.md). A prompt-injected page must not be able to widen authorization.

**Decision:** Add a Pi-extension-only tool `scope_add({ targets, reason? })` that lets the model *propose*
allow targets but never mutate scope directly:
- The extension validates targets with `parseScopeSpecs`, rejects missing interactive UI, and shows the exact
  target list and reason in `ctx.ui.confirm` ("Hiena: tambah scope?"). Any denial/abort/no-UI leaves scope
  unchanged.
- Only after explicit user approval does the trusted Pi extension call the existing user-only service control
  action `scope_add_allow` with note `pi: model scope request approved by user`; the service still commits the
  new scope revision and audits `scope_revision_created` with actor `user`. Private/local targets still trigger
  the existing second `allowPrivateAddresses` confirmation.
- The service tool catalog and standalone Durable runtime gain no scope tool; there is still no service tool or
  control action the model can call to change scope or select an engagement. Shared `TOOLS` stay at 34; the Pi
  extension exposes 35 tools including `scope_add`. `scope_add` is not available in `hiena run`/`hiena chat`
  (users there use `hiena scope ...`; a future runtime equivalent would need its own approval-gated decision).

**Consequences:** Hiena can ask to add an authorized target during a turn instead of dead-ending, and the user
approves the exact targets in the TUI with one confirmation; prompt-injected pages or model errors cannot widen
scope without that user action. Denied `scope_add` prompts remain a local UI event (not a service `tool_call`);
approved changes are audited as user scope revisions. This resolves the earlier D25 limitation for the interactive
Pi extension without making scope model-settable.
