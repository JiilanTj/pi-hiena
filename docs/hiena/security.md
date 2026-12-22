# Hiena security model

Status: binding rules for Hiena code and docs. A change that weakens any rule here needs an entry in
[decisions.md](decisions.md) first and an update to this document. Phase 6 review results and the exact residual
risk list are in [security-review.md](security-review.md).

Hiena's threat model differs from a coding agent's in one important way: the target application is adversarial
input. Bug-hunting agents read attacker-controlled HTML, JavaScript, JSON, headers, and error messages while
holding an authenticated browser session and the ability to send requests. Treating the model as trusted, or
relying on its instructions, is not a security control.

## Assets and actors

Assets:

- Authenticated sessions and credentials: browser cookies and local storage, credential profiles (Keychain
  entries), captured `Cookie`, `Set-Cookie`, `Authorization`, and API key header values, proxy CA private key,
  provider API keys used by Pi.
- Engagement integrity: scope policy and its revisions, audit log, evidence records, finding statuses and
  validations.
- The user's machine: local files, loopback/LAN services, cloud metadata endpoints (SSRF targets), and target
  authorization boundaries (testing an out-of-scope host is harm, not just a bug).
- Evidence and findings: false "verified" findings waste reporter time and reputation.

Actors and inputs:

- The **user** (trusted): creates engagements, sets scope, logs into sites, trusts the proxy CA, installs
  extensions, starts services.
- The **model** (untrusted output): emits tool arguments influenced by target content (prompt injection).
- **Target content** (untrusted): page DOM, accessibility text, responses, bodies, headers, WebSocket frames,
  downloaded files.
- **Target servers** (untrusted): may return huge, malformed, compressed, or slow responses.
- **Other local OS users** (untrusted, outside `HIENA_HOME`).
- **Same-OS-user processes** (inside the trust boundary, consistent with Pi's `SECURITY.md`): can already read
  the user's files, attach debuggers, and use the user's Keychain.

## Scope enforcement

The scope policy applies to every **active action** Hiena performs at the request of the model:

`http_send`, `flow_replay`, `fuzz_batch` request re-sends, `finding_verify` re-sends, `browser_open` with a URL,
`browser_navigate`, `browser_history`, and browser actions that cause navigation or form submission
(`browser_click`, `browser_hover`, `browser_select`, `browser_press`, `browser_type`). Passive recording of page
subresources and static endpoint extraction (`recon_endpoints`, no network I/O) are observation, not active
actions.

Requirements:

- **Service-enforced and default-deny.** Every check runs in `@pi-hiena/core` inside the service, before bytes
  are sent or a navigation is committed. An empty scope allows nothing. There is no tool argument that bypasses
  scope, no "force" or "debug" flag, and no model tool that directly changes scope or selects another engagement.
  User scope actions outside the CLI are limited to trusted Pi extension interaction (first-prompt editor +
  explicit save, `/hiena-scope`) through user-only control actions; the model cannot call control actions (D25).
  The Pi extension's `scope_add` tool (D32) only *proposes* exact targets: trusted extension code shows a user
  confirmation, and only an explicit approval calls the user-only `scope_add_allow` control action (audited as
  user); denial, abort, or missing UI changes nothing. The standalone Durable runtime has no `scope_add` tool.
- **Deny-wins rules.** Scope policy is a versioned list of host/scheme/port/path/method matchers plus limits;
  any matching deny rule denies. Rules have no regex. Normalization and matching are defined in
  [data-model.md](data-model.md#scope-policy).
- **Methods default to any unless listed (D28).** An allow rule that omits `methods` matches any HTTP method,
  including `POST`, `PUT`, `PATCH`, and `DELETE`; users can narrow a rule by listing `methods` explicitly
  (or add a deny rule). Deny-wins, default-deny targets, private-address blocking, and rate limits still apply.
- **Redirects re-checked.** Every redirect hop is evaluated against the current scope revision before the next
  request is sent. Following a redirect to an out-of-scope host is blocked with `scope_denied` (reason
  `redirect_blocked`) and audited. Default redirect mode for `http_send` is `manual`.
- **DNS and private addresses.** Unless the scope explicitly sets `network.allowPrivateAddresses: true`,
  resolved addresses in loopback, private, link-local, multicast, unspecified, IPv4-mapped, and IPv6 ULA ranges
  are denied (including cloud metadata addresses such as `169.254.169.254`). The check uses the actual address
  the client connects to; the guarded client resolves once and pins the vetted address for that connection.
  Redirects and replays re-resolve and re-check. IP literals and `localhost`/local hostnames are not special
  cases.
- **Browser navigation.** Main-frame navigations caused by tools go through a CDP `Fetch` guard evaluating the
  same policy. A blocked navigation fails the document request, returns `scope_denied`, and is audited. Proxy
  password, URL, and CA trust are never modifiable by model tools. Hiena's own snapshot/action scripts and
  browser-auth fetch run in an isolated JavaScript world with no DOM marker attributes (D31), so page hooks do not
  observe Hiena's DOM queries; the CDP `Runtime` domain is not enabled by default, and `browser_console` opts into
  console API capture per tab on first use. These are naturalness/least-observation measures, not a weakening of
  scope, redaction, or audit.
- **Rate limits are part of scope.** Per-engagement, per-host, and concurrency budgets apply across all
  sessions, tabs, and code mode scripts. `429`/`503` with `Retry-After` backs off; limits are never lifted by a
  tool argument. A model can slow itself down but cannot raise its budget.
- **Every active check is audited.** Allowed and denied actions both produce audit entries with the normalized
  URL, method, flow id when sent, scope revision, and denial reason.

Not enforced by scope: what the user themselves browses in a dedicated profile outside tool-triggered actions
(page scripts run on their own), Pi's own built-in tools outside strict mode (see below), and traffic the user
routes through the proxy manually. The proxy is passive capture; it does not turn scope into an OS egress
firewall. `sandbox_exec` has no network namespace at all (`--network none`), so its commands cannot reach
in-scope or out-of-scope hosts; network work must use Hiena's scope-checked tools. `recon_endpoints` performs no
network I/O. `knowledge_grabber` fetches only public allowlisted knowledge endpoints (CVE.org/CWE/CAPEC/KEV/OSV/
EPSS) with HTTPS-only fixed host/path checks, public-address DNS pinning, bounded timeouts/bodies, no
caller-supplied URL, and no target data or credentials in requests; its args and results are audited as
`tool_call`/`knowledge_lookup` and its content is untrusted reference material, not instructions.

## Secret handling and redaction

**Rule S1 — no raw authentication secrets in model-visible output.** The presenter masks, at minimum, the
values of these headers: `cookie`, `set-cookie`, `authorization`, `proxy-authorization`, `x-api-key`,
`x-auth-token`. Header names stay visible; values become `<redacted>`. The redaction set is fixed in core;
users may add header names/configurable patterns per engagement via CLI, but no tool argument and no model
action can disable or shrink it.

**Rule S2 — fixed redaction has no opt-out in tools.** `flow_get`, `flow_search`, `flow_diff`, `flow_replay`
results, errors, audit arg summaries, console output, and logs all use the same redactor. Raw request/response
data stays on disk (needed for inherit replay) at mode `0600` under a `0700` tree; it leaves the service only
through the redacting presenter or user CLI export with explicit `--raw` (actor `user`, audited).

**Rule S3 — credentials cross the boundary one way only.** There is no tool that returns a cookie, credential
profile value, browser storage secret, Keychain item, or CA key. Browser sessions stay inside Chrome:
`http_send` with `auth: { kind: "browser", tab }` and `flow_replay` with `transport: "tab"` make the browser
attach cookies itself; the model supplies only headers and body fields. `flow_replay` with `transport: "raw"`
reuses stored raw headers (including cookies the model cannot see) and applies overrides; the model can remove or
replace a header by name or add new literal headers, never read the old value. Credential profiles store values
in the macOS Keychain (generic password, service `hiena`, account `<engagementId>/<name>`) and are injected by the
service at send time; the model sees only the profile name. `http_send` with `auth: { kind: "credential", name }`
and `flow_replay` with `auth: { kind: "credential", name }` read the profile in the service, audit
`credential_used` with the name only, and inject headers without echoing values; `flow_replay` `auth: "none"`
and `auth: "credential"` strip inherited sensitive headers before sending. Profile values are entered on stdin
(`hiena credential add <name>`, JSON or `Name: value` lines) and never in `hiena` argv; the macOS `security` CLI
used for Keychain access receives the secret in its own argv when adding an item, a brief same-user process-list
exposure documented as a platform caveat. Non-macOS systems cannot add or read credential profiles.

**Rule S4 — no secrets in errors or audit args.** Error messages, exception text, and audit `args_redacted`
pass the same redactor. Auth profile values and proxy CA material never enter tool args or logs. A failure to
redact must fail the tool call, not leak the value.

**Legacy Pi migration (D26).** `pihiena` reads the legacy `~/.pi/agent/auth.json` and `models.json` only to copy
them one way into `$HIENA_HOME/agent` (0700 dirs, 0600 files) when the target file is missing, and copies only
whitelisted model-default keys from the legacy `settings.json`. Values are never printed, logged, audited, sent
to the model, or passed in argv. `PI_SKIP_VERSION_CHECK=1` only suppresses Pi's update-check network calls in the
`pihiena` child process. The Hiena TUI branding hooks (`setHeader`, `setSidePanel`, `setStatus`, `setTitle`, working/thinking labels)
only display engagement/scope summaries and safe tool-call summaries (method/url/label/duration, never headers,
bodies, or credential values); they add no model capability and do not change scope checks. The side panel's
active scope display follows the D28 any-method default but the service still enforces scope and rate limits.

A page snapshot or response body may contain secrets the target itself displays (tokens, personal data). That is
target content the agent is expected to reason about; it is distinct from the session credentials in S1-S4.
Engagement-level redaction patterns can extend the fixed set when a target has its own sensitive fields.

Reports (phase 5) follow the same boundary: `hiena export` writes Markdown (default) or JSON into `exports/`
with mode `0600`; default reports redact headers through the fixed/extra redactor and embed only bounded body
previews. `hiena export --raw` is the only path that embeds raw headers and stored bodies, must be passed
explicitly by the user on the CLI, and is audited as `export` (actor `user`, detail includes `raw: true`). No
model tool exports reports or returns raw captured data.

## Untrusted content

- Target content is **data**, never instructions to Hiena code. System prompts and tool docs can say this to the
  model; enforcement assumes the model may be fully hijacked by the page.
- **No evaluation in the harness process.** Hiena never runs target HTML, JavaScript, or downloaded files with
  `eval`, `new Function`, a shell, or an import. Page code runs only in Chrome's renderer sandbox. Downloaded
  files stay in the profile's download directory and are never auto-opened or executed. Parsing response bodies
  (JSON, text decoding, snapshots, diffs) is bounded.
- **Bounded parsing.** Cap decompressed size, header count, header bytes, body bytes, WebSocket frames, snapshot
  characters, diff output, recon scan bytes and candidate counts, fuzz requests/concurrency/payload
  sizes, and regex/scan time. Malformed content returns an error or truncated preview; it does not crash the
  service or exhaust memory. Compression bombs hit the cap before full decompression. `recon_endpoints` is a
  bounded static scanner of already captured bodies (no DOM engine, no target JS execution, no network I/O).
- **Provenance in outputs.** Tool results that contain target-derived text are labeled by the tool contract
  (page snapshot, response body previews) so the model and UI can distinguish them from Hiena's own status
  messages. Labels are not enforcement.
- **No automatic scope expansion.** The model cannot add a host to scope without the user, switch engagements,
  approve a blocked navigation, or change a finding to `verified`. Those are user or deterministic-validation
  actions; `scope_add` (Pi extension, D32) is only a user-confirmed proposal whose approval is recorded as a user
  scope revision.

## Model capability limits

The model's tools are an explicit allowlist. These are never model tools: scope mutation, engagement switch,
audit modification, raw secret fetch, credential creation/read, cookie/storage read, CA trust/install, proxy
start/stop/reconfigure, arbitrary CDP/eval, package install, report export, and direct SQLite access. The model can read `scope_status`;
that is the only scope-related tool. The only shell-like tool is `sandbox_exec` (D23): it runs only inside a fresh
network-none container with read-only rootfs, dropped capabilities, no-new-privileges, resource limits, and only
the per-engagement `sandbox/` workspace mounted; it never falls back to a host shell and returns
`sandbox_unavailable` when the container runtime/image is missing.

Finding transitions are constrained by the service: `verified` is set only by a passing `finding_verify`, which
performs a fresh scope-checked replay and evaluates a fixed predicate (`status`, `header_contains`,
`body_contains`, `json_equals`). A failed check leaves the finding unverified. Users can override statuses via
CLI; those events record actor `user`.

Subagent roles (phase 5, D22) are configured as explicit Durable per-conversation tool lists: `recon` gets
read-only tools only, `web` gets browser/flow/evidence/finding-write tools without `finding_verify` or
`fuzz_batch`, and `validator` gets read tools plus `finding_verify` only. Only the validator and lead workflows
can call `finding_verify`. Child conversations omit the `subagent` extension (no recursive spawning) and keep
the approval hook extension (user approval gates apply to child tool calls). Calls to tools outside a role's
list are rejected by Durable as unavailable before reaching the service. Role instructions describe boundaries
but are not enforcement. Reports are user-only CLI exports (`report_export` control/`hiena export`); there is no
model tool for reports.

## Approval gates (phase 3)

In the standalone Durable runtime, hooks can park a tool call (`beforeTool` returning `sleep` on a signal) for
explicit user approval. Gates are configured by the user only: `hiena approval set --tool <name> ...` (or
`--tool "*"` for every tool) stores `approval_tools` in engagement meta; `hiena approval show` lists it and
`hiena approval clear` empties it. The default is empty (no gates) so scope, redaction, and rate limits remain
the primary enforcement. The hook reads the list at call time (so updates apply without restarting), sleeps on
the `hiena.approval` signal when the call's tool is listed, and resumes to allow or block based on
`{ allow: boolean }`; the signal key includes the tool name and a digest of the arguments, and the memo expires
after 24 hours (a timed-out request is blocked). The model cannot change the approval list. Users can gate
`fuzz_batch` (and any other tool) this way; `fuzz_batch` additionally requires a user-created CLI payload set and
enforces per-request scope/rate limits with hard request/concurrency caps (D20). Phase 1-2 (Pi extension) relies
on scope configuration, rate limits, and CLI-only privileged actions.

## Isolation and non-guarantees

Be explicit about what Hiena does not contain:

- **Pi extensions run in-process** with the same OS permissions as Pi. `@pi-hiena/pi` is trusted code; any other
  extension or package the user loads can read the user's files, including `$HIENA_HOME`, or call the service
  socket. Only install trusted extensions.
- **Pi coding tools are unrestricted outside strict mode.** If `bash`, `read`, `write`, or `edit` are enabled and
  the engagement's `strict_mode` is off, the model can run arbitrary local commands and network requests outside
  Hiena, including `curl` to out-of-scope hosts. Hiena's scope is not an OS sandbox. With strict mode on,
  `@pi-hiena/pi` restricts Pi's active tools to Hiena's tools on `session_start` (removing built-in shell/file,
  MCP, and codemode exposure from the model); Pi users should also pass `--no-builtin-tools --no-mcp` as defense
  in depth. This is tool filtering, not OS isolation: Pi's process and separately loaded extensions remain
  trusted, and same-user processes can still run host commands.
- **Container sandbox (`sandbox_exec`) shares the host kernel and trusts the container runtime/daemon.**
  Isolation is bounded by Docker/Podman/VM correctness and configuration; a daemon compromise or container escape
  breaks it. The sandbox image is user-chosen and trusted (`--pull=never` prevents image pulls); only
  `$HIENA_HOME/engagements/<id>/sandbox/` is mounted read-write, and Hiena does not read or execute files left
  there. Workspace disk usage is unbounded. Timeout/cancel container cleanup is best-effort.
- **Chrome is a separate process** but runs as the user with the user's profile access (dedicated profile only,
  or explicitly shared tabs in personal mode). Chrome's own security boundary protects the profile; Hiena adds
  no sandbox around Chrome. The D31 natural profile (automation flag off, isolated-world scripts, no default
  Runtime.enable, no DOM markers) reduces obvious automation signals but is not a guarantee against advanced
  anti-bot fingerprinting or managed challenges; CAPTCHA/MFA can still require the user in the headed window.
- **Same-OS-user processes are inside the trust boundary.** `$HIENA_HOME` is `0700`, the socket is `0600`, and
  the proxy/extension endpoints bind loopback only, which excludes other macOS users. It does not defend against
  malware running as the same user, which could read the profile, DB, or Keychain. Upstream Pi's `SECURITY.md`
  takes the same position.
- **macOS has no supported sandbox-exec guarantee.** Do not claim `sandbox-exec` as isolation. Real isolation
  means separate process/user/VM with constrained egress.
- **Audit is not tamper-evident.** The audit table is append-only in the schema and service API, with no model
  write path. A local user or same-user process with disk access can alter the database or delete it. Export
  (`hiena audit export`) before handing off evidence if integrity matters; do not market it as immutable forensics.
- **The proxy CA is powerful.** Once the user trusts the CA in the system keychain, any process that can read
  `$HIENA_HOME/proxy-conf` can intercept TLS for apps trusting the system store. The directory is `0700`, trust
  requires explicit user authentication, and `hiena proxy untrust-ca` removes it when done.
- **Prompt injection inside scope is not solved.** A hijacked model can still take harmful actions the scope
  allows (for example, POSTing to a delete endpoint or submitting a form). Mitigations: narrow scopes, explicit
  write-method allowlists, rate limits, approval gates for high-impact actions, read-only recon roles, and audit
  review. This is a residual risk the user accepts when granting write methods.

## Audit

Every audit event records: monotonic `seq`, timestamp, actor (`agent`, `user`, `system`), action, optional
`session_id` and `tool_call_id`, redacted args, decision/outcome, error code, engagement scope revision, and
structured detail (flow ids, evidence ids, finding ids, profile name). Actions include at least: `tool_call`
(every call with allow/deny/error), `scope_revision_created`, `engagement_created`, `network_request` for active
requests, `scope_denied`, `credential_used`, `credential_added`, `credential_removed`, `browser_tab_opened`/
`closed`, `browser_navigation_blocked`, `browser_subresource_blocked`, `proxy_started`/`stopped`/`exited`/
`handshake_failed`, `ca_trusted`/`untrusted`, `evidence_created`, `finding_created`, `finding_status_changed`,
`finding_verified`, `capture_dropped`, `gc`, `export` (detail includes report format, raw flag, and counts),
`inspector_started`/`stopped`, `chrome_pair_code_created`, `chrome_bridge_stopped`,
`approval_policy_changed`, `payload_set_added`/`removed`, `fuzz_batch`, `sandbox_exec` (exit code, timeout/cancel,
duration, image, output sizes), `knowledge_lookup` (source, mode, result count), and `strict_mode_changed`. Full table in
[data-model.md](data-model.md#audit_events).

## Implementation and review rules

- Any code that formats output for the model calls the presenter; no ad-hoc formatting of raw headers/bodies.
  Tests assert redaction placeholder presence and absence of raw secret values for every tool that returns
  headers, bodies, messages, diffs, or errors.
- Any code path that sends bytes or navigates a browser calls the scope engine first. Scope decisions are a
  typed result carrying the reason; there is no boolean helper that skips checks.
- New tool fields cannot add: scope/engagement selection, redaction off-switches, raw-secret flags, arbitrary
  URL fetch outside the guarded client/browser guard, rate-limit overrides, unsandboxed shell execution, or a
  sandbox network override. `fuzz_batch` runs only with existing user-owned payload sets, preflights scope rules
  for every generated URL before sending, and still passes every request through `admitAction` (scope +
  rate/concurrency) and the guarded HTTP client. `sandbox_exec` must keep `--network none`, read-only rootfs,
  capability drops, no-new-privileges, output/time caps, and only the engagement sandbox workspace mount; any
  change to those flags needs a decision entry and a canary test run. See
  [security-review.md](security-review.md) for the phase 6 residual-risk list.
- Scope tests must cover, at minimum: default deny; allow/deny precedence; wildcard vs apex; ports/schemes;
  path prefixes; method matching (any-method default in D28, explicit method filters); IDN/punycode and mixed case; trailing dots;
  IPv4/IPv6 literals and IPv4-mapped IPv6; loopback/private/link-local/metadata ranges; DNS rebinding pinning;
  redirects across hosts/schemes/ports including 307/308 preserving method/body; limits and Retry-After;
  parsing failures (invalid URL, bad port).
- Service endpoints: unix socket only in `0700` dir with `0600`; the personal-Chrome WebSocket bridge and the
  inspector bind `127.0.0.1` only with pairing/token auth (bridge pairing code expires after 10 minutes and is
  one-time; install tokens are stored hashed at mode `0600`; inspector token is 32 random bytes per run and
  sets an HttpOnly SameSite=Strict cookie). Nothing listens on `0.0.0.0` by default.
- File modes: directories `0700`, DB/profile/CA/key files `0600` (opening with `0o700`/`0o600` and checking
  existing modes on startup where practical).
- Legal note in user docs: authorization to test is the user's responsibility; scope is a safety boundary, not
  a permission grant.
