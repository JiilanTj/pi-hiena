# Hiena security review (phase 6)

Date: 2026-12-22. Scope: review the implemented phases 1-6 against [security.md](security.md) and record
controls, tests, and residual risks. This is an engineering review, not an external audit.

## Scope enforcement

| Requirement | Implementation | Tests |
| --- | --- | --- |
| Service-enforced, default-deny scope for active actions | `HienaService.admitAction`/`checkHop` in `packages/hiena-core`; used by `http_send`, `flow_replay`, `fuzz_batch`, `finding_verify`, browser open/navigate and the browser `Fetch` navigation guard; scope changed only by CLI or explicit user-edited/confirmed Pi actions (D25) | `scope.test.ts`, `scope-inputs.test.ts`, `service-http.test.ts`, `browser.test.ts`, `browser-subresource.test.ts`, `fuzz.test.ts`, `hiena-pi` extension test |
| Deny-wins, explicit write methods, safe-method default | `scope/policy.ts` evaluation; CLI-only scope revisions; no scope mutation tool | `scope.test.ts`, `store.test.ts` (method default superseded by D28: any method unless listed) |
| Redirects re-checked, manual default | `http/client.ts` per-hop `verifyHop` + `redirect_blocked`; browser contexts manual only | `service-http.test.ts`, `scope.test.ts` |
| DNS/private-address blocking and pinning | `checkScopeUrl` resolves and classifies addresses; guarded client pins the vetted address | `scope.test.ts`, `service-http.test.ts` |
| Rate/concurrency limits across sessions/tools | per-engagement `RateLimiter` in `service.ts`; `fuzz_batch` waits on `retryAfterMs` and never exceeds policy concurrency | `rate-limit.test.ts`, `fuzz.test.ts` |
| Every active attempt audited | `scope_denied`, `network_request`, `rate_limited`, `tool_call` audit events | `service-http.test.ts`, `fuzz.test.ts` |
| Shell tools cannot bypass scope | Hiena has no host shell tool; `sandbox_exec` runs in a fresh network-none container; strict profile filters Pi's active tools to Hiena only | `sandbox.test.ts` (including Docker canary), `hiena-pi` extension test |

## Secret handling and redaction

- Presenter (`presenter.ts`) applies fixed header redaction (`cookie`, `set-cookie`, `authorization`,
  `proxy-authorization`, `x-api-key`, `x-auth-token`) plus engagement `extraHeaders` on every model-visible flow,
  diff, error, inspector API/HTML, and report path; tests assert absence of raw fixture secrets.
- No tool returns cookies, credentials, Keychain values, CA keys, or browser storage. `http_send`/`flow_replay`
  support credential profiles and browser/tab transports server-side; audit records profile name only.
- Credentials live in the macOS Keychain (injectable runner in tests); the `security` CLI argv exposure is a
  documented platform caveat (D16). Non-macOS cannot use credential profiles.
- Report export defaults to redacted headers and bounded previews; `--raw` is explicit CLI user action, audited
  (`export`, `raw: true`), written with mode 0600 under `exports/`; no model tool exports reports.
- Audit arguments pass `redactAuditArgs`; tool errors pass the same presenter path.

## Untrusted content and bounded parsing

- No target HTML/JS execution in the harness process: browser page code runs only in Chrome's renderer sandbox;
  `recon_endpoints` is a bounded static scanner; bodies/previews/diffs/WS frames/recon scan bytes/candidate
  counts/sandbox output are capped.
- Inspector UI renders with `textContent`, no `innerHTML`; report Markdown is a user file, not executed by Hiena
  (a viewer renders target-derived text; treat exported reports as untrusted content when sharing).
- Provenance/contract labels exist in tool docs; they are not enforcement.

## Model capability limits

- Explicit tool allowlist; no tools for scope mutation, engagement switching, audit edits, raw secret/CA retrieval,
  credential management, proxy/CA control, inspector control, report export, or direct SQLite access. The only
  shell-like tool is `sandbox_exec`, constrained by D23 (network none, read-only rootfs, dropped
  capabilities, no-new-privileges, pids/memory/cpu limits, noexec /tmp, host env/DB/profile/CA/Keychain not
  mounted, only the per-engagement workspace bind mount, `--pull=never`, bounded output/time).
- `finding_verify` is the only path to `verified` for model actors; subagent roles enforce `recon`/`web`/
  `validator` allowlists with Durable; only `validator` and lead can call `finding_verify`; children cannot spawn
  subagents; approvals apply to child tools.
- Approval gates are user-managed engagement meta (`approval_tools`), default empty, applied by a `beforeTool`
  hook to every conversation including subagents; timeout blocks; model cannot edit the list.

## Isolation and residual risks (exact)

1. **Strict profile is tool filtering, not OS isolation.** With `strict_mode` enabled, `@pi-hiena/pi` restricts
   Pi's active tools to Hiena tools on `session_start`; Pi also documents `--no-builtin-tools --no-mcp` as defense
   in depth. A separately loaded malicious extension, another process as the same user, or non-Hiena channels can
   still run host code. The Pi process and installed extensions are trusted.
2. **Container sandbox shares the host kernel and trusts the container runtime/daemon.** `sandbox_exec` isolation
   is only as strong as Docker/Podman/VM configuration: a daemon compromise, runtime configuration error, or
   kernel/container escape breaks it. The sandbox image is user-chosen and trusted; the runner never pulls images
   (`--pull=never`). Same-user malware can access the Docker daemon anyway (same OS user trust boundary).
3. **Sandbox has no network by design.** Commands cannot reach in-scope or out-of-scope hosts; all network work
   must go through Hiena's scope-checked tools. A canary test with a host loopback listener confirms zero
   connections from inside the sandbox when Docker and the configured image are available; otherwise that
   integration test is skipped and only unit tests cover runner flags/behavior.
4. **Sandbox workspace is writable and unbounded on disk.** Only `$HIENA_HOME/engagements/<id>/sandbox/` is
   mounted; a command can fill disk or leave untrusted files there. Hiena does not read or execute those files;
   users should clean the workspace or delete the engagement.
5. **Timeout/cancel cleanup is best-effort.** The runner kills the container client and runs `container rm -f`;
   a stalled runtime may briefly retain a container.
6. **Pi built-in tools outside strict mode are unrestricted.** Without strict mode, Pi's `bash`/file tools can
   make outbound requests outside Hiena scope; scope enforcement covers Hiena-mediated actions, not an OS firewall.
7. **Same-user processes are inside the trust boundary.** `$HIENA_HOME` is `0700`, sockets/DB/profile/CA/Keychain
   material are protected from other OS users, not from same-user processes.
8. **macOS has no supported `sandbox-exec` guarantee.** Hiena does not claim `sandbox-exec` isolation; real
   isolation is a separate process/container/VM.
9. **Audit is append-only in schema/API, not tamper-evident** against same-user disk access; export audit logs
   before handoff if integrity matters.
10. **Proxy CA is powerful**; trusting it is CLI-only with macOS authentication; untrust with `untrust-ca`.
11. **Prompt injection inside scope remains unsolved.** Narrow scopes, explicit write-method allowlists, rate
    limits, approval gates (including `subagent`/`sandbox_exec`/`fuzz_batch`), validator role boundaries, and audit
    review reduce damage; a hijacked model can still take allowed harmful actions.
12. **Raw exports contain unredacted captured data by design.** `hiena export --raw` requires explicit user CLI
    action and is audited; protect the file like any raw engagement data.
13. **Reports include target-derived text/body previews (redacted headers).** Do not treat them as sanitized
    against viewer-side markdown injection; share carefully.
14. **`recon_endpoints` `inScope` is rule-level and DNS-free.** It is a hint; probing performs full scope/DNS/
    private-address checks before sending.

## Review outcome

- Controls above were checked against the implementation and existing tests; no bypass of service-enforced scope,
  redaction, verification, or report-export boundaries was found in the reviewed code.
- Phase 6 additions verified locally: `npm run check`, all `packages/hiena-core`, `packages/hiena-pi`, and
  `apps/hiena` tests (including the Docker canary integration test on macOS with Docker 29.5.2 and
  `alpine:3.20`; the test skips cleanly when the daemon or image is absent).
- Residual risks 1-14 must be stated in release notes; no claim of OS-level isolation for Pi built-in tools or
  sandbox escape resistance beyond the container runtime is made.
