# Hiena data model

Status: schema phases 1-4 (schema version 3). SQL names are indicative; column sets and invariants are the
contract. Security requirements (redaction, permissions, trust boundaries) are in
[security.md](security.md).

## Principles

- **One SQLite database per engagement** under `$HIENA_HOME/engagements/<engagement-id>/hiena.sqlite`, owned by
  the service as its only writer. Node's built-in `node:sqlite` (or a pinned SQLite binding if needed) with
  `journal_mode=WAL`, `foreign_keys=ON`, `synchronous=FULL` for durability of evidence, findings, and audit.
- **Raw bytes live in content-addressed artifacts**, deduplicated by SHA-256. Flows, messages, and evidence
  reference artifacts by hash; nothing duplicates bodies in SQLite.
- **Raw data at rest, redacted at presentation.** Header values and bodies are stored raw so replay can inherit
  credentials without exposing them to the model. Every model-visible path runs the fixed redactor and caps from
  [tools.md](tools.md#limits).
- **IDs are opaque and time-sortable**: `prefix_` plus a 128-bit UUIDv7 in lowercase hex (`flw_0192...`).
  Prefixes: `eng_`, `flw_`, `evd_`, `fnd_`, `val_`, `snp_`; tab handles in memory are `tab_*`. Artifacts are
  keyed by `sha256:<64 hex>` (the `sha256:` prefix is omitted inside the artifact path).
- **Timestamps** are Unix epoch milliseconds (integers) in UTC. Durations are integer milliseconds.
- **JSON in SQLite** is compact UTF-8 text; header lists preserve order and duplicates as
  `Array<[name: string, value: string]>`.

## Engagement directory

```text
$HIENA_HOME/engagements/<engagement-id>/           0700
  hiena.sqlite                                     0600 (+ -wal, -shm while open)
  artifacts/<aa>/<bb>/<sha256>                     0600; aa/bb are the first 2/2 hex pairs of the hash
  exports/                                         0700; generated exports/reports (files 0600)
  sandbox/                                         0700; per-engagement workspace mounted at /work in sandbox containers
```

`HIENA_HOME` itself and `profiles/` / `proxy-conf/` are `0700`; `state.json`, `config.json`, lock, and sockets are
`0600`. The active engagement id is stored in `$HIENA_HOME/state.json` and overridable by `HIENA_ENGAGEMENT`.
Engagement ids are generated as `eng_<uuidv7>` at creation; `hiena init <name>` creates the directory, database,
default policy revision, and initial audit event.

## SQLite schema

Tables below are the phase 1 minimum; later phases add columns/tables through explicit schema versions
(`meta.schema_version`), never by mutating old rows incompatibly.

### `meta`

Key/value engagement metadata: `schema_version`, `engagement_id`, `name`, `created_at`, and JSON settings
(`config_json`: proxy toggle defaults, browser defaults, redaction extras). Schema version 2 adds the
`credential_profiles` table and the `approval_tools` meta key (JSON array of tool names or `["*"]` gated by the
standalone runtime's approval hook, user-managed via `hiena approval`). Schema version 3 adds the user-owned
`payload_sets` table (managed via `hiena payload`) and composite flow-search indexes. Phase 6 adds the
`strict_mode` meta key (`"1"`/`"0"`, CLI `hiena strict`, audited `strict_mode_changed`). The engagement name is a
label; policy lives in `scope_revisions`.

### `credential_profiles`

| Column | Type | Notes |
| --- | --- | --- |
| `name` | TEXT PK | profile name matching `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` |
| `created_at` | INTEGER | epoch ms |

Only profile names are stored here; the header secret (JSON `{"headers":[[name,value],...]}`) lives in the macOS
Keychain as a generic password with service `hiena` and account `<engagement_id>/<name>`. The model has no tool
that reads this table; the service resolves a profile only while sending a credentialed `http_send` or
`flow_replay` and audits `credential_used` with the name only.

### `payload_sets`

| Column | Type | Notes |
| --- | --- | --- |
| `name` | TEXT PK | payload set name matching `[A-Za-z0-9][A-Za-z0-9_-]{0,63}` |
| `created_at` | INTEGER | epoch ms of last replace |
| `items_json` | TEXT | JSON array of strings: 1-500 non-empty items, no CR/LF, max 2048 chars each |

Payload sets are user-owned CLI state (`hiena payload add <name>` reads stdin JSON array or one payload per line;
`list` returns names/counts only; `remove` deletes). The service validates bounds and audits
`payload_set_added`/`payload_set_removed` with name and count. The model can only reference a set by name in
`fuzz_batch`; missing names return `payload_not_found`; item contents are not stored in audit, but payloads used in
a batch appear in that tool call's arguments inside the `fuzz_batch` tool result and flows.

The standalone Durable runtime stores its tables in the same `hiena.sqlite` under the table prefix `durable`
(e.g. `durable_conversations`, `durable_entries`, `durable_tasks`, `durable_submissions`), created by
`@earendil-works/pi-durable`; Hiena's own tables keep their unprefixed names. In phase 5, subagent
conversations use the same durable tables with `ownerTaskId` ownership links; no extra Hiena tables are added.

### `scope_revisions`

| Column | Type | Notes |
| --- | --- | --- |
| `revision` | INTEGER PK | 1, 2, ... monotonically increasing, never reused |
| `created_at` | INTEGER | epoch ms |
| `created_by` | TEXT | always `user` in phase 1 (CLI) |
| `note` | TEXT | optional user note |
| `policy_json` | TEXT | full policy (see below) |

The active revision is `MAX(revision)`. Every update inserts a new row; old rows are immutable. Flows, audit
events, and validations store the revision they ran under. Changing scope never edits old rows.

### `flows`

| Column | Type | Notes |
| --- | --- | --- |
| `id` | TEXT PK | `flw_*` |
| `source` | TEXT | `browser` \| `proxy` \| `http` \| `replay` |
| `parent_flow_id` | TEXT NULL | replay source or redirect/hop origin when known |
| `tab_id` | TEXT NULL | `tab_*` handle for browser capture/replay in a tab |
| `started_at` | INTEGER | epoch ms |
| `duration_ms` | INTEGER NULL | null while in flight; flows listed only once complete |
| `request_method` | TEXT | uppercase |
| `request_url` | TEXT | absolute URL as sent; canonical form for http/replay, captured URL for browser/proxy |
| `request_host` | TEXT | normalized lowercase host |
| `request_port` | INTEGER | explicit or scheme default |
| `request_path` | TEXT | path + query as sent |
| `request_http_version` | TEXT NULL | e.g. `HTTP/1.1`, `HTTP/2` |
| `request_headers_json` | TEXT | ordered `[name, value][]`, raw on disk |
| `request_body_hash` | TEXT NULL | `sha256:...` artifact of retained bytes |
| `request_body_size` | INTEGER NULL | observed byte size (decoded transfer body) |
| `request_body_truncated` | INTEGER | 0/1, 1 when capture cap cut the stored bytes |
| `response_status` | INTEGER NULL | null on network failure |
| `response_http_version` | TEXT NULL | |
| `response_headers_json` | TEXT NULL | ordered `[name, value][]`, raw on disk |
| `response_mime` | TEXT NULL | parsed media type without parameters |
| `response_body_hash` | TEXT NULL | |
| `response_body_size` | INTEGER NULL | |
| `response_body_truncated` | INTEGER | 0/1 |
| `response_body_unavailable` | INTEGER | 0/1 (body evicted or not captured) |
| `error_code` | TEXT NULL | `dns_failure`, `tls_failure`, `timeout`, `cancelled`, `connection_refused`, `connection_reset`, `protocol_error`, `body_capture_failed` |
| `error_message` | TEXT NULL | short sanitized message |
| `scope_revision` | INTEGER | revision active at send time |
| `created_at` | INTEGER | row commit time |

Indexes: `(started_at DESC, id)`, `(request_host, started_at DESC)`, `(response_status, started_at DESC, id DESC)`,
`(source, started_at DESC, id DESC)`, `(request_method, started_at DESC, id DESC)`, `(parent_flow_id)`, `(tab_id)`,
plus the legacy single-column `(response_status)`, `(source)`, and `(request_method)`. Text search (`urlText`)
uses a case-insensitive substring on `request_url` (SQLite `LIKE`/`instr`; no FTS index on headers in phase 1).

Redirect hops from browser/proxy capture are separate flows with their own `started_at`; `parent_flow_id` links
to the first hop when the capture source allows it. Replays set `parent_flow_id` to the replayed flow and
`source = 'replay'`; `finding_verify` replays also set `source = 'replay'` and are linked by the validation row.

### `flow_messages`

WebSocket frames (phase 1 capture, `flow_messages` tool phase 2):

| Column | Type | Notes |
| --- | --- | --- |
| `flow_id` | TEXT | references `flows(id)` |
| `seq` | INTEGER | per-flow sequence starting at 1 |
| `direction` | TEXT | `sent` \| `received` |
| `at_ms` | INTEGER | epoch ms |
| `opcode` | TEXT | `text` \| `binary` |
| `size` | INTEGER | full frame payload size |
| `payload_hash` | TEXT NULL | artifact of retained payload bytes |
| `payload_truncated` | INTEGER | 0/1 |

Primary key `(flow_id, seq)`.

### `artifacts`

| Column | Type | Notes |
| --- | --- | --- |
| `hash` | TEXT PK | `sha256:<hex>` |
| `size` | INTEGER | stored bytes |
| `mime` | TEXT NULL | best-known type |
| `created_at` | INTEGER | |

File path is `artifacts/<hex[0:2]>/<hex[2:4]>/<hex>`, written atomically (temp file in same directory, then
rename). Missing or unreadable files at read time produce a clear `body_unavailable` result, never a crash.
Referenced artifacts are not deleted while flows/evidence rows reference them; `hiena gc` (later) removes
unreferenced files and rows.

### `evidence`

| Column | Type | Notes |
| --- | --- | --- |
| `evidence_id` | TEXT PK | `evd_*` |
| `created_at` | INTEGER | |
| `title` | TEXT | |
| `note` | TEXT | |
| `digest` | TEXT | SHA-256 over the canonical evidence record (refs + title + note) |
| `created_by` | TEXT | `agent` |

### `evidence_refs`

| Column | Type | Notes |
| --- | --- | --- |
| `evidence_id` | TEXT | |
| `seq` | INTEGER | order as given |
| `kind` | TEXT | `flow` \| `artifact` |
| `ref` | TEXT | flow id or artifact hash |

Primary key `(evidence_id, seq)`. Evidence rows and refs are immutable; no model tool updates or deletes them.

### `findings`

| Column | Type | Notes |
| --- | --- | --- |
| `finding_id` | TEXT PK | `fnd_*` |
| `created_at` | INTEGER | |
| `updated_at` | INTEGER | |
| `title` | TEXT | |
| `severity` | TEXT | `info` \| `low` \| `medium` \| `high` \| `critical` |
| `category` | TEXT NULL | free-form short label |
| `cwe` | TEXT NULL | e.g. `CWE-639` |
| `target_url` | TEXT NULL | |
| `summary` | TEXT | |
| `steps_json` | TEXT | JSON array of strings |
| `status` | TEXT | `hypothesis` \| `reproduced` \| `verified` \| `rejected` |
| `validation_id` | TEXT NULL | set only when status is `verified` |
| `created_by` | TEXT | `agent` \| `user` |

### `finding_evidence`

`(finding_id, evidence_id, added_at)` primary key `(finding_id, evidence_id)`. `finding_update` may add/remove;
the audit log records link/unlink events.

### `validations`

| Column | Type | Notes |
| --- | --- | --- |
| `validation_id` | TEXT PK | `val_*` |
| `finding_id` | TEXT | |
| `created_at` | INTEGER | |
| `source_flow_id` | TEXT | flow whose request was replayed |
| `replay_flow_id` | TEXT | fresh replay flow created by verification |
| `check_json` | TEXT | the predicate, tagged union |
| `passed` | INTEGER | 0/1 |
| `detail` | TEXT | short explanation, redacted |

Validation rows are append-only. Setting `verified` requires the latest validation for the finding to have
`passed = 1` and match the current `source_flow_id`; a failed validation leaves the status unchanged.

### `audit_events`

| Column | Type | Notes |
| --- | --- | --- |
| `seq` | INTEGER PK AUTOINCREMENT | monotonic |
| `at` | INTEGER | epoch ms |
| `actor` | TEXT | `agent` \| `user` \| `system` |
| `action` | TEXT | e.g. `tool_call`, `network_request`, `scope_denied`, `scope_revision_created`, `credential_used`, `credential_added`, `credential_removed`, `approval_policy_changed`, `payload_set_added`, `payload_set_removed`, `fuzz_batch`, `sandbox_exec`, `knowledge_lookup`, `evidence_created`, `finding_created`, `finding_status_changed`, `finding_verified`, `browser_navigation_blocked`, `browser_subresource_blocked`, `proxy_started`, `proxy_stopped`, `proxy_exited`, `proxy_handshake_failed`, `ca_trusted`, `ca_untrusted`, `capture_dropped`, `gc`, `export`, `strict_mode_changed`, `inspector_started`, `inspector_stopped`, `chrome_pair_code_created`, `chrome_bridge_stopped` |
| `session_id` | TEXT NULL | adapter session id |
| `tool_call_id` | TEXT NULL | Pi tool call id |
| `args_redacted_json` | TEXT NULL | arguments through the redactor |
| `decision` | TEXT NULL | `allowed` \| `denied` \| `ok` \| failed outcome |
| `error_code` | TEXT NULL | |
| `scope_revision` | INTEGER NULL | revision at event time |
| `detail_json` | TEXT NULL | structured ids (flow, evidence, finding, validation, profile name, normalized URL, denial reason); never secrets |

No foreign keys on flow/evidence ids in audit so rows remain valid after any future deletion; indexes on
`(at)`, `(action)`, `(session_id)`, `(tool_call_id)`. `hiena audit export` writes JSONL ordered by `seq`. The log
is append-only through the service API; it is not tamper-evident against a same-user process (see
[security.md](security.md#isolation-and-non-guarantees)).

## Scope policy

Stored as `policy_json` in `scope_revisions`. The phase 1 shape:

```json
{
  "rules": [
    {
      "effect": "allow",
      "hosts": ["app.example.test", "*.example.test"],
      "schemes": ["https"],
      "ports": [443],
      "paths": ["/api", "/v1/"],
      "methods": ["GET", "HEAD", "OPTIONS", "POST"]
    },
    {
      "effect": "deny",
      "hosts": ["billing.example.test"]
    }
  ],
  "limits": {
    "requestsPerSecond": 5,
    "perHostPerSecond": 2,
    "maxConcurrent": 4
  },
  "network": {
    "allowPrivateAddresses": false
  },
  "browser": {
    "profileId": "eng_0192...",
    "subresourcePolicy": "observe"
  },
  "redaction": {
    "extraHeaders": []
  }
}
```

Field rules:

- A rule matches a request when **all** fields it specifies match (OR within a list, AND across fields). An
  omitted `hosts`/`schemes`/`ports`/`paths`/`methods` means "any" for that dimension, except an omitted `ports`
  on an `allow` rule means only the scheme default (80/443) and an omitted `methods` means any HTTP method
  (D28). Listing `methods` on a rule narrows it to those uppercase tokens. An `effect: "deny"` rule with no
  other fields matches everything (useful as a final catch-all; deny already wins).
- `hosts`: exact hostname (`app.example.test`) or wildcard `*.example.test`, which matches one or more subdomain
  labels (`a.example.test`, `a.b.example.test`) but not the apex `example.test`. Wildcards elsewhere in a label,
  or IP ranges/CIDR, are invalid (`invalid_arguments` at scope edit). Exact IP literals are allowed in rules but
  private addresses still need `network.allowPrivateAddresses: true`.
- `schemes`: lowercase; default allowed set is `https` and `http`; any other scheme is denied. URLs with embedded
  credentials (`https://user:pass@host/`) are rejected before scope evaluation with `invalid_arguments`.
- `ports`: integers 1-65535; omitted means the URL's effective port (scheme default 443/80) must match an allow
  rule's effective port or an allow rule omitting ports allows any port. Non-default ports never match an
  allow rule that omitted `ports`? Keep simple and strict: an allow rule omitting `ports` allows only the scheme
  defaults (80/443). To allow another port the rule must list it.
- `paths`: prefix matches on the canonical pathname at segment boundaries: `/api` matches `/api`, `/api/`, and
  `/api/x`, not `/apix`. Trailing slash in the rule requires the slash. Omitted means any path.
- `methods`: uppercase HTTP tokens; omitted means any method (D28).

### Normalization and evaluation

The same canonicalization is used for checking, storage (`request_host`), and display in denial messages:

1. Parse the URL with WHATWG URL. Reject malformed URLs and non-http(s) schemes (unless a rule explicitly lists
   the scheme, still phase 1 only supports `http` and `https` in the guarded client; other schemes are denied).
2. Lowercase host; normalize trailing dot (`example.test.` → `example.test`); convert IDN labels to ASCII
   (punycode) via the URL parser; keep IPv6 bracketed form for matching.
3. Fill effective port from the scheme; discard default port from URL display.
4. Canonicalize path: dot-segment removal, percent-encoding normalization per the URL parser; empty path → `/`.
5. Evaluate in order:
   a. If any `deny` rule matches → deny with reason `not_in_scope` and the matching rule id.
   b. If no `allow` rule matches → deny (`not_in_scope`; `method_not_allowed` if host/scheme/port/path matched
      an allow rule but only the method failed; `port_not_allowed` / `scheme_not_allowed` analogously).
   c. Resolve DNS. Every returned address must pass the network policy: unless `allowPrivateAddresses` is true,
      reject loopback (`127.0.0.0/8`, `::1`), private (`10/8`, `172.16/12`, `192.168/16`, IPv6 ULA `fc00::/7`),
      link-local (`169.254/16`, `fe80::/10`), multicast, unspecified, broadcast, and IPv4-mapped forms of all of
      these. A rejected address denies the action with reason `private_address`.
   d. Check rate-limit/concurrency budgets; failure returns `rate_limited` with `retryAfterMs`.
6. On redirects, repeat steps 1-6 for every hop before sending it. Redirect to a blocked hop is
   `scope_denied` with reason `redirect_blocked`. `http_send` default is manual redirects.

Path/host edge cases (encoded slashes, unusual percent-encoding, uppercase/per-cent host tricks, trailing dots,
IPv4-mapped IPv6) are pinned by the phase 1 scope test matrix before implementation is accepted.

### Other policy behavior

- `browser.profileId` chooses the Chrome profile directory; changing it is a scope revision (user CLI). Only one
  profile per engagement in phase 1.
- `browser.subresourcePolicy`: `observe` (default; page subresources load and are recorded) or `block_outside`
  (phase 2+: CDP `Fetch` blocks subresource requests whose URL is out of scope).
- `redaction.extraHeaders`: additional header names to mask in model-visible output; it extends, never removes,
  the fixed set in security.md.
- Limits defaults: `requestsPerSecond: 5`, `perHostPerSecond: 2`, `maxConcurrent: 4`. Values must be positive;
  scope edits validate the shape and reject unknown fields (`scope_set` stays CLI-only).
- Initial revision 1 has `rules: []`, default limits, `allowPrivateAddresses: false`, `subresourcePolicy:
  "observe"`, empty `extraHeaders`. Empty scope allows nothing.

## Redaction rules

Applied at every model-visible boundary (tool text, details, errors, console output, audit args, diff output):

- Header names compared case-insensitively. Fixed set: `cookie`, `set-cookie`, `authorization`,
  `proxy-authorization`, `x-api-key`, `x-auth-token`. Values become `<redacted>`; names/order/count remain.
  Applied to whole combined values (`set-cookie` lists are masked as one value).
- `redaction.extraHeaders` extends the set per engagement.
- For diffs, sensitive headers report only added/removed/changed by name; never before/after values.
- Request/response body previews are not heuristically redacted in phase 1; they are capped, and target secrets
  are considered part of the content the agent works with. Engagement-level body redaction patterns may be added
  in a later schema version after a decision.
- Auth headers injected by credential profiles never appear in any tool argument echo, audit arg, flow preview,
  or error; only the profile name appears (`credential_used` audit detail).
- Inspector API responses and HTML go through the same redacting presenter; the inspector never returns raw
  header values or credential material.
- Storage remains raw for inherit replay and evidence; CLI `hiena export --raw` is the only path returning raw
  data and is audited with actor `user`. Default exports redact.

## Retention and export

No automatic deletion. `hiena engagement delete` removes the whole directory after confirmation. `hiena gc`
(phase 2+) removes artifacts unreferenced by any flow/evidence and their rows.

`hiena export [--format markdown|json] [--raw] [--out <name>] [--finding <id>...]` (phase 5, service control
action `report_export`, actor `user`, audited as `export`) writes a report into the engagement's `exports/`
directory at mode `0600` (atomic write). `--format` defaults to `markdown`; `--out` accepts only a safe basename
(`[A-Za-z0-9][A-Za-z0-9._-]{0,127}`, no `..`); without `--out` the file is `report-<generatedAt>.<md|json>`.
`--finding` filters to explicit finding ids (missing id returns `finding_not_found`).

Both formats derive from one report document (`schemaVersion: 1`): `engagement { id, name, scopeRevision }`,
`findings` (presented finding fields plus `validation` when verified), `evidence` (ids, titles, notes, digests,
`flowIds`, `artifactHashes`), `validations`, `flows` (all flows referenced by evidence refs and validation
source/replay flows, in id order), and `artifacts` (metadata `{ hash, size, mime }` for evidence artifact refs).
Default exports (`raw: false`) redact sensitive headers with the fixed/extra redactor and embed bounded body
previews (`kind: text` with preview data, `kind: binary` metadata, or `unavailable`). `--raw` (`raw: true`) is the
only path that embeds raw headers and full stored bodies (text as UTF-8, binary as base64, with stored-truncation
flags); it is explicit CLI-only and audited with `raw: true` in the `export` detail. Report JSON/Markdown files are
never exposed through model tools or the inspector.
