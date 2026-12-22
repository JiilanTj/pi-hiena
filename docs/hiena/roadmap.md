# Hiena roadmap

Status: phase plan as of 2026-12-21. Each phase is a vertical slice that can be run and tested; do not start a
phase before the previous phase's acceptance criteria pass. New ideas go into the phase they belong to or into
[decisions.md](decisions.md), not into the current slice.

Foundation reminder: keep upstream Pi packages untouched unless a decision records why. New code lives in
`packages/hiena-core`, `packages/hiena-pi`, `apps/hiena`, `extensions/hiena-chrome`, and `packages/hiena-core/sidecars`.

## Phase table

| Phase | Theme | Main deliverables |
| --- | --- | --- |
| 0 | Design | `docs/hiena/*`, AGENTS.md rules, fork README notice (done) |
| 1 | MVP vertical slice | Service, scope engine, store, CDP browser, flow tools, replay/diff, evidence/findings/verify, Pi adapter, CLI (implemented 2026-12-22) |
| 2 | Proxy and traffic depth | mitmproxy sidecar, proxy capture, CA commands, WebSocket messages, proxy status, drop metrics, optional subresource blocking (implemented 2026-12-22) |
| 3 | Standalone app, inspector, credentials, personal Chrome | Durable runtime, local web inspector, Keychain credential profiles, MV3 extension tab sharing, approval gates (implemented 2026-12-22) |
| 4 | Recon and controlled fuzzing | `recon_endpoints`, bounded fuzz/replay batches, code mode recipe examples (implemented 2026-12-22) |
| 5 | Multi-agent and reporting | Durable subagent allowlists (lead/recon/web/validator), report export (implemented 2026-12-22) |
| 6 | Isolation and macOS hardening | Network-none container sandbox, strict profile, security review, Tauri deferral (implemented 2026-12-22; see [security-review.md](security-review.md)) |
| 7 | Human-in-the-loop E2E acceptance | Manual script for checks needing a person: Chrome extension pairing/sharing, login/MFA/CAPTCHA, CA trust prompt, real-provider standalone runtime, packaging smoke (D21) |

## Phase 0: design (done with this change)

Deliverables: `docs/hiena/README.md`, `design.md`, `security.md`, `tools.md`, `data-model.md`, `roadmap.md`,
`decisions.md`; Hiena section in `AGENTS.md`; fork notice in root `README.md`.

Acceptance: docs cross-reference each other consistently; `npm run check` still passes (no code changed).

## Phase 1: MVP vertical slice

Status: implemented 2026-12-22 in `packages/hiena-core`, `packages/hiena-pi`, and `apps/hiena`. `npm run check`
and the three Hiena test suites pass (40 tests total); browser integration tests launch the installed local Chrome
in headless mode and are skipped only when Chrome is unavailable. Deviations recorded during implementation:
browser-context `http_send`/`flow_replay` supports `redirects: "manual"` only (`follow` returns
`not_supported`), and the service honors `HIENA_CHROME_HEADLESS=1` for CI/fixture tests.

Goal: an agent running in Pi can, inside a user-created engagement scope, drive an authenticated dedicated
Chrome, see captured traffic, replay a modified request, diff responses, save evidence, and verify a finding —
with scope, redaction, and audit enforced by the service.

Deliverables:

1. **`@pi-hiena/core`**
   - Engagement lifecycle (`init`, `use`, `list`, open DB, schema version, migrations), active engagement
     resolution from `state.json`/`HIENA_ENGAGEMENT`.
   - Scope engine: policy validation, normalization/matcher, deny-wins, safe-method default, redirect loop,
     private-address/DNS checks, rate limits/concurrency. Unit tests for the full scope matrix.
   - Store: SQLite schema from [data-model.md](data-model.md), single writer, WAL, artifacts (atomic writes,
     0700/0600), audit append, redacting presenter, body caps/truncation.
   - Guarded HTTP client: `http_send` with raw/auth-browser modes, redirect policy, timeouts, body decode/cap,
     error flows.
   - Flow tools: `flow_search`, `flow_get`, `flow_replay` (raw and tab transports), `flow_diff`.
   - Evidence/finding tools: `evidence_save`, `evidence_list`, `finding_create`, `finding_update`,
     `finding_get`, `finding_list`, `finding_verify` with the four checks.
   - Browser controller: Chrome discovery, dedicated profile launch with `--remote-debugging-pipe`, CDP
     transport, tab lifecycle, snapshot/refs, click/type/press/scroll/wait/screenshot/console, network capture
     into flows, main-frame navigation guard, `browser_wait({ for: { kind: "user" } })`.
   - Service: Unix socket server (`run/hiena.sock`, 0600, singleton lock), NDJSON protocol, schema validation,
     cancellation, auto-start from adapter, graceful shutdown of Chrome.
2. **`@pi-hiena/pi`**
   - Pi extension package registering the phase 1 tools; forwards calls to the service; maps results and errors.
   - Package instructions (system prompt snippet via extension) summarizing the workflow and that scope is
     enforced outside the model.
3. **`apps/hiena`**
   - `hiena` CLI: `init`, `use`, `list`, `scope show/add/remove/set`, `service`, `browser start/status/stop`,
     `flow list/show`, `evidence list`, `finding list/show`, `audit export`; usable with the service running or
     as the service entry.
4. **Workspace wiring**
   - New packages added to root `tsconfig.json` paths and `vitest.config.ts` projects; `apps/hiena` added to
     `scripts/check.mjs` (its own Biome/tsc step) if it lives outside root `packages/*` type checking.
   - Package tests run with the repo's vitest conventions; no network/paid providers in tests.

Acceptance criteria (manual script against a local fixture app, automated where possible):

1. `hiena init demo`, `hiena scope add` for `http://127.0.0.1:<port>` with `allowPrivateAddresses: true`
   (test fixture), `hiena use demo`; no scope mutation tool exists.
2. `browser_open` launches dedicated Chrome headed; `browser_navigate` reaches the fixture page; snapshot returns
   interactive refs; click/type/press work; stale refs fail with `ref_stale`.
3. Navigating or submitting to an out-of-scope host returns `scope_denied` (`redirect_blocked` for redirects),
   sends nothing, and writes an audit event. Private address without the policy flag is denied.
4. Browser XHR/fetch/downloads produce `browser` flows; `flow_search` filters by host/method/status; `flow_get`
   returns headers with `<redacted>` for `cookie`/`authorization`/`set-cookie`; raw cookie values never appear
   in any tool output.
5. `flow_replay` modifies a query/header/body value and creates a `replay` flow whose `parent_flow_id` points at
   the original; raw transport inherits hidden Cookie; `flow_diff` reports deterministic status/header/body
   changes; `http_send` works with `auth: { kind: "none" }` and `{ kind: "browser", tab }`.
6. `evidence_save` creates immutable evidence from flows/artifacts; `finding_create` starts as hypothesis;
   `finding_update` reaches reproduced only with evidence; `finding_verify` on a passing check sets verified
   with a `val_*` and a fresh replay flow; a failing check leaves status unchanged; the model cannot set
   verified directly.
7. Rate limit (for example `requestsPerSecond: 1`) denies excess calls with `rate_limited`; `Retry-After`
   backoff works in `follow` mode.
8. Every state change and active network action has an audit event; `hiena audit export` emits valid JSONL;
   `hiena flow list` works from the CLI; service restart preserves flows/evidence/findings/audit and profile
   cookies.
9. Unit/integration tests: scope matrix (including IDN, IPv4/IPv6/mapped, trailing dots, redirects, DNS
   pinning), redaction on every tool output including errors, store CRUD/atomic artifacts, replay/diff,
   finding transitions/verify, socket protocol/cancellation, service singleton. Browser integration tests use the
   locally installed Chrome and the fixture server; they skip with a clear message if Chrome is absent.
10. `npm run check` passes and the new packages' test files pass via the repo test runner.

Explicitly not in phase 1: mitmproxy/proxy capture, WebSocket messages tool, personal Chrome extension,
credential profiles, standalone Durable sessions, web inspector, recon/fuzz tools, subagents, Tauri.

## Phase 2: proxy and traffic depth

Status: implemented 2026-12-22. Verified against mitmproxy 12.3.2 installed in a temporary venv via
`HIENA_MITMDUMP_PATH`; the proxy integration test skips when `mitmdump` is unavailable. Implementation notes:
proxy state is runtime-only (default port 8080, started/stopped by CLI control actions, not persisted); the
capture socket is `run/px-<engagement-suffix>.sock` to stay under macOS's 104-byte `sun_path` limit; the CA is
one per `$HIENA_HOME/proxy-conf` shared by engagements; the browser uses `--proxy-bypass-list=<-loopback>` so
loopback targets are also captured; browser-context requests keep manual redirects; `flow_messages` accepts an
optional `previewBytes` (8 KiB default, 32 KiB max).

Deliverables: mitmproxy addon + supervisor + unix socket stream; proxy flows (`source: "proxy"`); CA commands
(`proxy trust-ca`/`untrust-ca`/`status`); `proxy_status` tool; `flow_messages` tool (WebSocket frames from
browser/proxy); optional `browser.subresourcePolicy: "block_outside"`; capture drop counters and audit
`capture_dropped`; `hiena gc`; retention docs.

Acceptance: `hiena proxy start` runs mitmproxy bound to 127.0.0.1 only; browsing through the configured proxy
captures flows into the same store; CA trust/untrust requires explicit CLI user action and reports fingerprint;
proxy crash does not take the service down; dropped capture is reported without stalling traffic; WS frames are
listed/capped/redacted; proxy capture does not bypass scope for `http_send`/`flow_replay`/browser navigation.

## Phase 3: standalone app, inspector, credentials, personal Chrome

Status: implemented 2026-12-22. Implementation notes: `hiena run`/`hiena chat` open a Durable `Harness` over the
engagement's `hiena.sqlite` with table prefix `durable` and one root conversation per engagement (model catalog from
`@earendil-works/pi-ai` built-in providers, `--model provider/modelId` or `HIENA_MODEL`); approval-gated tools are
configured by the user with `hiena approval set --tool <name>|--tool '*'` (empty by default) and persist as
engagement meta `approval_tools`; a `beforeTool` hook parks gated calls on the `hiena.approval` signal (keyed by
tool name plus a hash of arguments, 24 h expiry) and `waitForSettled` prompts the CLI (or `--yes`), including
rediscovered parking tasks after a restart. Credential profiles use the macOS `security` CLI (service `hiena`,
account `<engagementId>/<name>`, secrets entered on stdin, never in `hiena` argv; the `security` subprocess still
receives the value in its own argv, a documented platform caveat); profile names live in SQLite table
`credential_profiles`. The inspector is a dependency-free Node loopback server (`127.0.0.1`, default port 8787,
port 0 supported) serving redacted read-only JSON and a vanilla HTML page; the token is generated per run and may
be passed as query (sets an HttpOnly SameSite=Strict cookie), bearer header, or cookie. The Chrome extension
bridge is a dependency-free RFC6455 loopback WebSocket server (default port 7633) with 10-minute one-time pairing
codes, hashed per-install tokens in `$HIENA_HOME/chrome-clients.json` (0600), and per-tab `chrome.debugger`
sharing; the browser controller attaches lazily and maps shared tabs onto the same `tab_*` handles. Tests cover
durable persistence/restart, approval allow/deny/restart, credential injection/redaction, inspector auth/redaction,
and extension pairing/tab sharing (with a local WebSocket test client). Human-touch acceptance checks (real Chrome
extension pairing/sharing, real-provider `hiena run`/`hiena chat`) are deferred to Phase 7 per D21.

Deliverables:

- `apps/hiena` standalone runtime on `@earendil-works/pi-durable`: durable conversations tied to engagements,
  resume after crash, `beforeTool` approval gates for configured high-impact actions (wired to CLI/TUI prompt
  and signal), local web inspector (flows/evidence/findings, read-only, loopback + per-run token).
- Credential profiles in macOS Keychain (`hiena credential add <name>` reading values from stdin/TTY, never
  argv); `http_send`/`flow_replay` `auth.kind: "credential"`; audit `credential_used` with profile name only.
- MV3 extension `extensions/hiena-chrome`: pairing code flow, loopback WebSocket, `chrome.debugger` per
  explicitly shared tab, `browser_tabs`/tools over shared tabs, detach handling.
- Decision entries for items left open in design.md (web stack, session/engagement mapping, approval UX).

Acceptance: standalone `hiena` runs a durable session that survives service/agent restart; inspector shows
redacted flows and findings behind the loopback token; credential values never appear in model context, logs,
or audit; extension shares only the chosen tab, detaching breaks tool calls cleanly, and other tabs' URLs never
reach the service.

## Phase 4: recon and controlled fuzzing

Status: implemented 2026-12-22. Implementation notes: `packages/hiena-core/src/recon/extract.ts` is a pure,
bounded extractor for HTML attributes/scripts, JavaScript quoted strings/bare URLs, and JSON string values
(no DOM parser, no target JS execution); `recon_endpoints` scans explicit flow ids or the 50 most recent
response-body flows, resolves candidates against each source flow URL, sorts/dedupes them, and marks `inScope`
with the scope rule engine for GET plus literal private-address checks (no DNS during extraction). Payload sets
are user-owned via `hiena payload add|list|remove` (stdin JSON array or one per line; schema version 3 table
`payload_sets`; controls `payload_add`/`payload_list`/`payload_remove`; audit `payload_set_added`/`removed`);
the `fuzz_batch` tool replays a stored flow raw per selected payload with `url`/`query`/`header`/`body` placements,
defaults 20 requests / concurrency 1 (max 100 / 8), preflights scope rules before any send, waits on rate limits,
passes an AbortSignal into the guarded HTTP client (cancelled in-flight flows record error code `cancelled`),
and records every request as a `replay` flow plus a `fuzz_batch` audit summary. Recipes live in
`docs/hiena/recipes.md` and are extracted and run offline via `@earendil-works/pi-codemode` in
`packages/hiena-core/test/recipes.test.ts`. `npm run bench:flow-search` in `packages/hiena-core` seeds 100k flows
and measures p50/p95 for recent/host/status/composite/urlText/source filters against the 50 ms p95 budget
(added composite `(response_status|source|request_method, started_at DESC, id DESC)` indexes; local run is under
1.5 ms p95 per scenario). Tests cover extraction determinism/decoding/scope marking/bounds, fuzz placements,
scope preflight, rate/concurrency compliance, cancellation and flow/audit recording, CLI payload commands, and
recipes.

Deliverables: `recon_endpoints` deterministic extractor (HTML/JS/JSON, bounded, in-scope marking); a bounded
intruder/fuzz capability (CLI-driven payload sets + concurrency + rate limits + result storage as flows) exposed
as tool(s) only with explicit scope/approval semantics; code mode recipe examples in docs/tests; performance
benches for flow search at 100k rows.

Acceptance: endpoint extraction is deterministic on fixtures and never executes target JS; fuzzing respects
rate/concurrency limits, stops on cancel, records every request, never leaves scope; recipes run offline
against the fixture server.

## Phase 5: multi-agent and reporting

Status: implemented 2026-12-22. Implementation notes: `apps/hiena/src/runtime.ts` installs a runtime-only
`subagent(role, task)` tool on the lead conversation plus fixed role allowlists (`SUBAGENT_ROLE_TOOLS`): `recon`
(read-only tools including `recon_endpoints`), `web` (browser tools, `http_send`, flow read/replay/diff/messages,
`recon_endpoints`, evidence/finding create/update/reads; no `finding_verify` or `fuzz_batch`), and `validator`
(read tools plus `finding_verify`). Each child conversation is task-owned and configured in its creation commit
with `configure(tx, id, { extensions, tools, instructions })`, excluding the `subagent` extension so children
cannot spawn further subagents; the approval `beforeTool` hook extension is inherited by every child, so user
gates apply to child tool calls too. `subagent` is replay-safe (owner-task lookup), returns the child's final
answer and `{ conversationId, role, status }` details, and errors cleanly for unavailable/failed children.
Reports: `packages/hiena-core/src/report/report.ts` plus control action `report_export` and CLI
`hiena export [--format markdown|json] [--raw] [--out <name>] [--finding <id>...]`; Markdown is the default,
JSON is schema version 1, both include engagement metadata, findings with validation records, evidence,
referenced flows, and artifact metadata. Redacted exports mask fixed/extra sensitive headers and cap body
previews; `--raw` (explicit CLI flag) embeds raw headers and full stored bodies (UTF-8/base64) with truncation
flags. Files are written atomically under the engagement's `exports/` dir with mode 0600; `--out` is restricted
to a safe basename; every export is audited as `export` (actor user, detail includes format/raw/counts). Tests:
`apps/hiena/test/roles.test.ts` verifies each role's exact offered tools, rejects out-of-allowlist calls without
reaching the service, verifies a finding through the validator role, and checks approval gating inside a child;
`packages/hiena-core/test/report.test.ts` checks redaction, references, raw export, modes, validation errors, and
audit. Decision D22 records allowlists, formats, and raw-export boundary.

Deliverables: Durable subagent roles with tool allowlists (recon: read tools; web: browser/flow tools;
validator: `finding_verify`/reads only; lead: orchestration), approval gate integration, report generator
(Markdown/JSON, redacted by default, raw only via explicit user export), decision on report format from
design.md open questions.

Acceptance: a subagent cannot call tools outside its allowlist (tested); only the validator/lead workflow can
produce verified findings; generated reports reference evidence and pass redaction tests.

## Phase 6: isolation and macOS hardening

Status: implemented 2026-12-22. Implementation notes: `packages/hiena-core/src/sandbox/runner.ts` runs
`sandbox_exec` commands in a fresh container via `docker` (override `HIENA_CONTAINER_RUNTIME`; image
`HIENA_SANDBOX_IMAGE`, default `alpine:3.20`, `--pull=never`) with `--network none`, read-only rootfs,
`--cap-drop ALL`, `no-new-privileges`, pids/memory/cpu limits, noexec/nosuid `/tmp` tmpfs, host uid/gid mapping,
minimal `HOME=/tmp`, and only `$HIENA_HOME/engagements/<id>/sandbox/` mounted at `/work`; output capped at
64 KiB/stream, timeout default 30 s/max 120 s, cancel/timeout kills the container; missing runtime/daemon/image
returns `sandbox_unavailable` with no host-shell fallback and the handler audits `sandbox_exec`. Strict profile:
meta `strict_mode` toggled by `hiena strict on|off|status` (control `strict_get`/`strict_set`, audit
`strict_mode_changed`); `@pi-hiena/pi` checks `strict_get` on `session_start` and sets active tools to Hiena tools
only on strict engagements; the standalone runtime takes `strict` from the engagement and configures the root
tool list explicitly; Pi docs also use `--no-builtin-tools --no-mcp` as defense in depth. Security review is in
`docs/hiena/security-review.md`; Tauri is deferred (D24). Tests: `sandbox.test.ts` covers runner args, fake-runner
tool behavior/validation/audit/unavailable errors, strict control actions, and a Docker canary test that started
a host loopback listener and confirmed the sandbox cannot reach it (run locally on macOS with Docker 29.5.2 and
`alpine:3.20`: 5/5 passed; the canary test skips cleanly when daemon or image is absent); `hiena-pi` extension test
confirms strict mode filters out `bash`/`read`/`write`/`edit`; `roles.test.ts` confirms a strict runtime exposes
only Hiena tools plus `subagent`; CLI tests cover `hiena strict`.

Deliverables: sandboxed/remote execution option for untrusted work (container/VM via `packages/env` or a
documented local runner), strict profile with no unsandboxed `bash`/file tools, egress constraints for the
sandbox, optional signed/notarized desktop shell (Tauri decision recorded), security review against
[security.md](security.md).

Acceptance: strict-mode engagement cannot make outbound requests outside scope even through shell tools (tested
against a canary listener); docs state the exact residual risks; no release claims exceed tested behavior.

## Phase 7: human-in-the-loop E2E acceptance

Status: planned (dedicated final phase, D21). Human-touch checks from earlier phases are tracked here instead of
blocking automated suite completion:

- Phase 3 deferred checks: load `extensions/hiena-chrome` unpacked in personal Chrome, pair with
  `hiena chrome pair`, share a real tab, confirm `browser_tabs`/tools work and detach/close produces `tab_not_found`,
  and confirm unshared tabs' URLs/titles never reach the service (verify audit/bridge state); run `hiena run` and
  `hiena chat` against a real model provider with approval prompts (allow/deny) and restart resume; verify
  Keychain credential add/use with real macOS Keychain prompts.
- Manual script for login/MFA/CAPTCHA in headed dedicated Chrome, proxy CA trust/untrust macOS auth prompt and
  proxy browsing, inspector in a real browser, and packaging smoke on a clean macOS user account.
- TUI branding: launch `pihiena` and confirm the Hiena header/theme/footer status, no Pi update banners or startup
  resource/skill listing, `/hiena-scope` refresh, and no dependency on legacy `~/.pi`.

Acceptance: each item has a recorded result (pass/fail + notes) from a human operator on macOS; failures are filed
as issues or fixed before release.

## Test strategy across phases

- Unit tests for pure logic (scope matcher/canonicalization, policy validation, redaction, diff, check
  evaluation, hashing/artifact paths, schema validation).
- Integration tests for the service over its Unix socket with a local fixture HTTP server; browser tests use the
  installed Chrome and skip cleanly when unavailable; proxy tests use a local mitmproxy when available.
- Negative security tests are part of acceptance for each network/secret-touching tool: out-of-scope URL,
  redirect to out-of-scope, private address/DNS rebinding, redaction in every response and error, model attempt to
  set verified/mutate scope/inject raw-secret flags (tools do not exist; schema rejects unknown fields).
- No real external targets, paid providers, or network access in the default test run. No secrets in fixtures
  beyond obvious test tokens; assertions check their absence in output.
- Repo conventions: tests live in each package under `test/`, one file per source mechanism by concept;
  shared-worker rules in root `AGENTS.md` apply (`vitest.shared-setup.ts`, isolated files marked when needed).
- Benchmarks: flow search and snapshot latency budgets from design.md are measured by benches, not guessed;
  `packages/hiena-core/test/flow-search-bench.ts` (`npm run bench:flow-search`) reports p50/p95 at 100k flows
  against the 50 ms p95 budget.

## Resolved during phase 1 implementation

1. Chrome discovery and pipe transport were verified on macOS with the installed Google Chrome (standard app path,
   `--remote-debugging-pipe`, headed default, `HIENA_CHROME_HEADLESS=1` for tests/CI).
2. SQLite binding: Node's built-in `node:sqlite` (`DatabaseSync`) with WAL, foreign keys, synchronous=FULL.
3. Scope canonicalization and evaluation edge cases are covered by `packages/hiena-core/test/scope.test.ts`
   (wildcards, IDN/punycode, ports/schemes, path segment prefixes, methods, deny-wins, private/mapped addresses,
   DNS failures, redirects).
4. Extension package layout: `@pi-hiena/pi` exposes `./dist/index.js` through the `pi` manifest; root build
   builds `hiena-core`, `hiena-pi`, and `apps/hiena` after upstream packages, and `npm run check` covers
   `apps/hiena` with its own Biome and tsc steps.
