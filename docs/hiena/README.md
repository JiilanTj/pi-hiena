<p align="center">
  <img alt="Pi-Hiena logo" src="assets/pi-hiena.svg" width="112">
</p>

# Hiena

Hiena is the agentic bug-hunting harness added by this fork of Pi (`pi-hiena`). It gives a Pi agent a scoped
Chrome, captured HTTP traffic, scope-checked request replay and diffing, evidence capture, and findings that need
a reproducible validation before they count as verified.

Status (2026-12-22): phases 1-6 are implemented. Phase 1 covers `packages/hiena-core`, `packages/hiena-pi`,
and `apps/hiena` (store, scope engine, guarded HTTP, dedicated Chrome/CDP, flows, replay/diff,
evidence/findings/verify, audit, service socket, Pi extension, CLI, tests). Phase 2 adds the mitmproxy sidecar
with HTTP/WebSocket capture, `flow_messages`, `proxy_status`, CA commands, `browser.subresourcePolicy:
"block_outside"`, drop accounting, and `hiena gc`. Phase 3 adds the standalone Durable runtime (`hiena run` /
`hiena chat` with approval gates), the loopback read-only web inspector, macOS Keychain credential profiles,
and the personal-Chrome MV3 extension bridge (`hiena chrome pair`). Phase 4 adds deterministic static
`recon_endpoints` extraction, CLI-owned payload sets (`hiena payload`) with the bounded `fuzz_batch` tool,
offline code mode recipes ([recipes.md](recipes.md)), and the 100k-row `flow_search` bench. Phase 5 adds Durable
subagent roles (`recon`, `web`, `validator`) with enforced tool allowlists plus the `Subagent` orchestration
tool (`subagent`), and CLI report export (`hiena export`, Markdown/JSON, redacted by default, explicit `--raw`).
Phase 6 adds the network-none container sandbox tool `sandbox_exec`, the strict engagement profile
(`hiena strict`), security review findings ([security-review.md](security-review.md)), and the Tauri deferral
decision (D24). Phase 7 remains planned for human-in-the-loop E2E checks. Additional fork tooling (2026-12-23):
`pihiena` launcher with isolated profile, Hiena TUI header/theme/side panel (D25-D29), any-method default scope
rules (D28), the `knowledge_grabber` research tool with curated cards plus allowlisted live CVE/CWE/CAPEC/
KEV/OSV/EPSS lookups (D30), and the dedicated Hiena browser flow with optional tabs, broader interaction, and a
natural Chrome profile (D31). The documents here are the binding plan and rules; the upstream Pi docs stay in
`README.md` and `packages/*/docs`.

## Reading path

| Document | What it settles |
| --- | --- |
| [design.md](design.md) | Architecture: processes, service, browser, proxy, HTTP client, stores, model integration, layout |
| [security.md](security.md) | Threat model, scope enforcement, redaction, credential handling, trust boundaries, audit |
| [tools.md](tools.md) | Model-facing tool catalog: inputs, outputs, semantics, errors, limits |
| [data-model.md](data-model.md) | Engagement directory, SQLite schema, scope policy JSON, IDs, artifacts, redaction rules |
| [recipes.md](recipes.md) | Runnable code mode recipe examples (recon/probe, bounded fuzz), tested offline |
| [security-review.md](security-review.md) | Phase 6 review against security.md: controls, tests, and residual risks |
| [roadmap.md](roadmap.md) | Phases 0-7 with deliverables, acceptance criteria, and test strategy |
| [decisions.md](decisions.md) | Decision log; later entries supersede earlier ones |

Read `README.md`, `design.md`, `security.md` and `decisions.md` in full before changing Hiena code or docs. Read
`tools.md` and `data-model.md` when changing tool contracts or storage. The agent-facing working rules for this
fork are in [AGENTS.md](../../AGENTS.md) under "Pi Hiena (fork)".

## Quick start (`pihiena`)

Build once (`npm run build` from the repo root), then launch the Pi Hiena TUI:

```bash
pihiena
```

On first run `pihiena` ensures an active engagement (`pihiena` by default, or pass `--engagement <name>`), prints
the engagement/scope summary, prepares the isolated profile under `$HIENA_HOME/agent`, and starts Pi with the
Hiena extension, Hiena header/theme/footer status, and only Hiena tools active (no built-in bash/file/MCP tools
or skills; use `--with-builtin-tools` to opt out). Pi never reads `~/.pi/agent`: on first run `pihiena` copies
provider auth (`auth.json`), custom models (`models.json`), and default model settings from the legacy profile
when the target is missing, without printing secrets, then sets `theme: "hiena-light/hiena-dark"` and
`quietStartup: "header"` in the Hiena settings. `PI_SKIP_VERSION_CHECK=1` suppresses Pi's version and package
update notices. The old `~/.pi` directory is unused afterwards and can be removed. Connect a provider inside Pi
with `/login` or `/model` (or pass Pi flags such as `--model provider/model-id` after `pihiena`).

When the engagement scope is empty, paste your bug-bounty brief (details + scope text) into the first Pi prompt.
The Hiena extension deterministically extracts URL/wildcard/IP/domain targets and opens an editor; review/edit
the allow list and save (with an explicit confirmation if local/private hosts are included). Scope is recorded as
a user action, then the agent runs and can read it via `scope_status`. Later additions use `/hiena-scope <targets>`
(or `hiena scope add` for detailed methods/paths); in the Pi TUI the model can also call `scope_add` to propose
targets, which always opens a confirmation dialog and changes nothing unless you approve (D32). You can also
pre-seed rules non-interactively:

```bash
pihiena --scope example.com --scope '*.example.com' --model provider/model-id
pihiena --scope http://127.0.0.1:8080 --allow-private
pihiena --engagement my-bounty --scope https://app.example.com/api
```

Browser work uses Hiena's own dedicated headed Chrome: the agent calls `browser_navigate`/`browser_open`
directly, `tab` is optional (active tab by default), and no personal-Chrome extension pairing or mitmdump setup is
needed. The dedicated profile starts with natural Chrome flags and no page-visible Hiena markers or default CDP
Runtime console capture; the personal-Chrome extension remains optional.

The Hiena extension adds a branded header (engagement, scope revision, allow/deny counts, strict/private state,
and hints), a full-height right side panel in fullscreen mode, a footer status line, working/thinking labels,
and refreshes them after user-confirmed scope changes. The side panel shows SESSION metadata (engagement,
scope counts, strict/private flags, model/thinking, workdir, rate limits), SCOPE TARGETS (wrapped allow/deny
rules), and live ACTIVITY (tool calls with running/ok/error state and duration; only safe argument summaries,
never headers or bodies). It appears when the terminal is at least 110 columns wide. Allow rules without an
explicit `methods` list now allow any HTTP method, including `POST`/`PUT`/`PATCH`/`DELETE` (D28); scope targets
remain default-deny and user-mutated. Pi sessions and auth live under `$HIENA_HOME/agent`; Pi's startup resource
listing and update banners are hidden in `pihiena`. Existing engagements/scopes are reused. The model has no
direct scope-mutation tool; `scope_add` only proposes targets and requires explicit user confirmation, so scope
changes always require a user action and are audited. `pihiena -- --help` forwards
help to Pi.

## What Hiena adds

Pi stays the agent runtime. Hiena adds a local service that owns everything security-relevant outside the model
and the agent process:

- **Scope engine**: a default-deny engagement policy checked in the service before every active network action,
  including redirects and resolved addresses.
- **Browser**: Hiena's own dedicated headed Chrome profile per engagement, started automatically and driven over
  CDP with optional tabs, snapshot/click/hover/type/select/press/scroll/wait/screenshot/console/history tools,
  automatic network capture, isolated-world scripts with no DOM markers, and natural Chrome startup flags
  (D31). Personal-Chrome mode remains optional through an MV3 extension sharing individual tabs with explicit
  user consent; the agent does not need pairing or mitmdump for Hiena's browser.
- **Traffic store**: captured flows from the browser, an optional mitmproxy sidecar, and Hiena's own HTTP client,
  with content-addressed artifacts and fixed redaction on every model-visible path.
- **Replay and diff**: resend a stored request with overrides, raw or from a browser tab, and compare responses
  deterministically.
- **Evidence and findings**: immutable evidence records, findings with explicit status transitions, and
  `finding_verify` as the only way for the model to mark a finding verified.
- **Credentials**: macOS Keychain profiles injected at send time; model context, logs, and audit see only names.
- **Standalone runtime and inspector**: durable engagement conversations on Durable with configurable approval
  gates, plus a loopback read-only web inspector behind a per-run token.
- **Knowledge on demand**: `knowledge_grabber` returns curated, source-attributed bug-hunting cards
  (OWASP/WSTG/API/ASVS/cheat sheets/PortSwigger/PayloadsAllTheThings/HackTricks, OWASP GenAI/Agentic/Smart
  Contract, disclosure guidance) and allowlisted live lookups for CVE.org, CWE, CAPEC, CISA KEV, OSV, and EPSS;
  instructions tell the agent to research first and try creative/out-of-the-box hypotheses when standard checks
  fail. Mobile, desktop, AI red-team, and Web3 execution support remain future work.
- **Recon and bounded fuzzing**: deterministic offline endpoint extraction from captured bodies
  (`recon_endpoints`), user-owned CLI payload sets (`hiena payload`), and scope/rate-checked `fuzz_batch` replays
  that record every request and stop on cancel.
- **Subagent roles and reports**: Durable subagents with enforced tool allowlists (`recon`, `web`, `validator`;
  lead orchestration) and `hiena export` Markdown/JSON reports (redacted by default, raw only by explicit CLI).
- **Sandboxed shell and strict profile**: `sandbox_exec` runs untrusted commands in a network-none, read-only
  container over a per-engagement workspace; `hiena strict` removes Pi built-in shell/file tools from model
  exposure (tool filtering plus documented Pi flags; see [security-review.md](security-review.md) for residual
  risks).
- **Audit**: every tool call, scope change, active request, credential use, evidence and finding transition.

## Layout

New work lives in fork-owned paths. Upstream packages are not renamed or restructured.

```text
packages/hiena-core/                 @pi-hiena/core: domain logic, store, scope, browser/HTTP/proxy, credentials, inspector, recon, fuzz, sandbox, report, service
  sidecars/mitmproxy/addon.py        mitmproxy addon (Python) shipped with hiena-core (phase 2)
  test/flow-search-bench.ts          flow_search 100k-row benchmark (npm run bench:flow-search)
packages/hiena-pi/                   @pi-hiena/pi: Pi extension adapter registering Hiena tools (shared schemas in src/tools.ts)
apps/hiena/                          @pi-hiena/hiena: `hiena` CLI, service entry, durable standalone runtime (run/chat)
extensions/hiena-chrome/             MV3 extension for personal-Chrome tab sharing (phase 3)
docs/hiena/                          this documentation (including recipes.md and assets/pi-hiena.svg)
```

## Ground rules

- Only test targets you own or have written permission to test. Scope enforcement bounds what the agent can do;
  it is not authorization.
- The model is not trusted to keep scope, secrets, or findings honest. Enforcement lives in the service
  (`@pi-hiena/core`), never in the system prompt.
- Every finding needs evidence; `verified` needs a passing deterministic validation, not a model claim.
- Keep the fork close to upstream Pi. Add packages and apps; touch upstream packages only when a documented
  reason requires it.

## Credits and license

Hiena is a fork of [Pi](https://github.com/earendil-works/pi). The root [LICENSE](../../LICENSE) is MIT,
Copyright (c) 2026 Earendil Inc. The Pi-Hiena logo ([assets/pi-hiena.svg](assets/pi-hiena.svg)) is adapted
from Pi's logo and distributed under the same MIT license; it is Hiena fork branding, not an official Pi mark.

## Upstream baseline

This fork starts from upstream Pi at `d974c3f45` (2026-12-16), all packages at version `1.10.0`. Upstream docs
describe Pi's agent loop, coding-agent, TUI, Chord, Durable and apps; they remain accurate for those packages.
Hiena docs describe additions only and do not change upstream behavior until the corresponding code lands.
