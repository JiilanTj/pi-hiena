// Engagement SQLite schema and data access for scope revisions, flows, evidence, findings, validations, and audit.

import { createHash } from "node:crypto";
import { DatabaseSync } from "node:sqlite";
import { HienaError } from "../errors.ts";
import { newId } from "../ids.ts";
import { clampLimit, LIMITS } from "../limits.ts";
import type { ScopePolicy } from "../scope/policy.ts";
import { validateScopePolicy } from "../scope/policy.ts";
import type {
	AuditInput,
	AuditRecord,
	EvidenceRecord,
	EvidenceRef,
	FindingRecord,
	FindingSeverity,
	FindingStatus,
	FlowMessageRecord,
	FlowRecord,
	FlowSearchFilter,
	FlowSource,
	FlowSummary,
	HeaderPair,
	PayloadSetSummary,
	ValidationCheck,
	ValidationRecord,
} from "./types.ts";

const SCHEMA_VERSION = "3";

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS scope_revisions (
	revision INTEGER PRIMARY KEY,
	created_at INTEGER NOT NULL,
	created_by TEXT NOT NULL,
	note TEXT NOT NULL,
	policy_json TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS artifacts (
	hash TEXT PRIMARY KEY,
	size INTEGER NOT NULL,
	mime TEXT,
	created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS flows (
	id TEXT PRIMARY KEY,
	source TEXT NOT NULL,
	parent_flow_id TEXT,
	tab_id TEXT,
	started_at INTEGER NOT NULL,
	duration_ms INTEGER,
	request_method TEXT NOT NULL,
	request_url TEXT NOT NULL,
	request_host TEXT NOT NULL,
	request_port INTEGER NOT NULL,
	request_path TEXT NOT NULL,
	request_http_version TEXT,
	request_headers_json TEXT NOT NULL,
	request_body_hash TEXT,
	request_body_size INTEGER,
	request_body_truncated INTEGER NOT NULL DEFAULT 0,
	response_status INTEGER,
	response_http_version TEXT,
	response_headers_json TEXT,
	response_mime TEXT,
	response_body_hash TEXT,
	response_body_size INTEGER,
	response_body_truncated INTEGER NOT NULL DEFAULT 0,
	response_body_unavailable INTEGER NOT NULL DEFAULT 0,
	error_code TEXT,
	error_message TEXT,
	scope_revision INTEGER NOT NULL,
	created_at INTEGER NOT NULL
) STRICT;

CREATE INDEX IF NOT EXISTS idx_flows_started ON flows(started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_host ON flows(request_host, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(response_status);
CREATE INDEX IF NOT EXISTS idx_flows_source ON flows(source);
CREATE INDEX IF NOT EXISTS idx_flows_parent ON flows(parent_flow_id);
CREATE INDEX IF NOT EXISTS idx_flows_tab ON flows(tab_id);
CREATE INDEX IF NOT EXISTS idx_flows_method ON flows(request_method);

CREATE TABLE IF NOT EXISTS flow_messages (
	flow_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	direction TEXT NOT NULL,
	at_ms INTEGER NOT NULL,
	opcode TEXT NOT NULL,
	size INTEGER NOT NULL,
	payload_hash TEXT,
	payload_truncated INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (flow_id, seq)
) STRICT;

CREATE TABLE IF NOT EXISTS evidence (
	evidence_id TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	title TEXT NOT NULL,
	note TEXT NOT NULL,
	digest TEXT NOT NULL,
	created_by TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS evidence_refs (
	evidence_id TEXT NOT NULL,
	seq INTEGER NOT NULL,
	kind TEXT NOT NULL,
	ref TEXT NOT NULL,
	PRIMARY KEY (evidence_id, seq)
) STRICT;

CREATE TABLE IF NOT EXISTS findings (
	finding_id TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	title TEXT NOT NULL,
	severity TEXT NOT NULL,
	category TEXT,
	cwe TEXT,
	target_url TEXT,
	summary TEXT NOT NULL,
	steps_json TEXT NOT NULL,
	status TEXT NOT NULL,
	validation_id TEXT,
	created_by TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS finding_evidence (
	finding_id TEXT NOT NULL,
	evidence_id TEXT NOT NULL,
	added_at INTEGER NOT NULL,
	PRIMARY KEY (finding_id, evidence_id)
) STRICT;

CREATE TABLE IF NOT EXISTS validations (
	validation_id TEXT PRIMARY KEY,
	finding_id TEXT NOT NULL,
	created_at INTEGER NOT NULL,
	source_flow_id TEXT NOT NULL,
	replay_flow_id TEXT NOT NULL,
	check_json TEXT NOT NULL,
	passed INTEGER NOT NULL,
	detail TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS credential_profiles (
	name TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS payload_sets (
	name TEXT PRIMARY KEY,
	created_at INTEGER NOT NULL,
	items_json TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS audit_events (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	at INTEGER NOT NULL,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	session_id TEXT,
	tool_call_id TEXT,
	args_redacted_json TEXT,
	decision TEXT,
	error_code TEXT,
	scope_revision INTEGER,
	detail_json TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_flows_response_status_started ON flows(response_status, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_source_started ON flows(source, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_request_method_started ON flows(request_method, started_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit_events(at);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);
CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_events(session_id);
CREATE INDEX IF NOT EXISTS idx_audit_tool_call ON audit_events(tool_call_id);
`;

type Row = Record<string, unknown>;

const SEVERITIES: readonly FindingSeverity[] = ["info", "low", "medium", "high", "critical"];

/** One engagement's SQLite store. The service is its only writer. */
export class HienaStore {
	private readonly db: DatabaseSync;

	private constructor(db: DatabaseSync) {
		this.db = db;
	}

	/** Opens (or creates) an engagement database and applies the schema. */
	static open(dbFile: string): HienaStore {
		const db = new DatabaseSync(dbFile);
		db.exec("PRAGMA journal_mode = WAL");
		db.exec("PRAGMA foreign_keys = ON");
		db.exec("PRAGMA synchronous = FULL");
		db.exec("PRAGMA busy_timeout = 5000");
		db.exec(SCHEMA_SQL);
		const store = new HienaStore(db);
		if (store.getMeta("schema_version") === undefined) store.setMeta("schema_version", SCHEMA_VERSION);
		else if (store.getMeta("schema_version") !== SCHEMA_VERSION) store.setMeta("schema_version", SCHEMA_VERSION);
		return store;
	}

	/** Closes the database connection. */
	close(): void {
		this.db.close();
	}

	/** Runs a function inside one transaction. */
	transaction<T>(fn: () => T): T {
		this.db.exec("BEGIN IMMEDIATE");
		try {
			const result = fn();
			this.db.exec("COMMIT");
			return result;
		} catch (error) {
			try {
				this.db.exec("ROLLBACK");
			} catch {
				// The original error wins.
			}
			throw error;
		}
	}

	getMeta(key: string): string | undefined {
		const row = this.db.prepare("SELECT value FROM meta WHERE key = ?").get(key) as Row | undefined;
		return row === undefined ? undefined : stringField(row, "value");
	}

	setMeta(key: string, value: string): void {
		this.db
			.prepare("INSERT INTO meta(key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
			.run(key, value);
	}

	/** Initializes engagement metadata and the initial default-deny scope revision. */
	initializeEngagement(engagementId: string, name: string, createdAt: number, initialPolicy: ScopePolicy): void {
		this.transaction(() => {
			this.setMeta("engagement_id", engagementId);
			this.setMeta("name", name);
			this.setMeta("created_at", String(createdAt));
			const row = this.db.prepare("SELECT MIN(revision) AS min_revision FROM scope_revisions").get() as Row;
			if (row.min_revision === null) {
				this.insertScopeRevision(initialPolicy, "initial default-deny policy", "user", createdAt);
			}
		});
	}

	insertScopeRevision(
		policy: ScopePolicy,
		note: string,
		createdBy: "user" | "system",
		createdAt = Date.now(),
	): number {
		const validated = validateScopePolicy(policy);
		const row = this.db.prepare("SELECT MAX(revision) AS max_revision FROM scope_revisions").get() as Row;
		const next = typeof row.max_revision === "number" ? row.max_revision + 1 : 1;
		this.db
			.prepare(
				"INSERT INTO scope_revisions(revision, created_at, created_by, note, policy_json) VALUES (?, ?, ?, ?, ?)",
			)
			.run(next, createdAt, createdBy, note, JSON.stringify(validated));
		return next;
	}

	getScope(): { revision: number; policy: ScopePolicy } {
		const row = this.db
			.prepare("SELECT revision, policy_json FROM scope_revisions ORDER BY revision DESC LIMIT 1")
			.get() as Row | undefined;
		if (row === undefined) throw new HienaError("internal", "Engagement has no scope revision");
		const revision = numberField(row, "revision");
		const policy = validateScopePolicy(JSON.parse(stringField(row, "policy_json")));
		return { revision, policy };
	}

	insertFlow(flow: FlowRecord): FlowRecord {
		this.db
			.prepare(
				`INSERT INTO flows(
					id, source, parent_flow_id, tab_id, started_at, duration_ms,
					request_method, request_url, request_host, request_port, request_path, request_http_version,
					request_headers_json, request_body_hash, request_body_size, request_body_truncated,
					response_status, response_http_version, response_headers_json, response_mime,
					response_body_hash, response_body_size, response_body_truncated, response_body_unavailable,
					error_code, error_message, scope_revision, created_at
				) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.run(
				flow.id,
				flow.source,
				flow.parentFlowId,
				flow.tabId,
				flow.startedAt,
				flow.durationMs,
				flow.request.method,
				flow.request.url,
				flow.request.host,
				flow.request.port,
				flow.request.path,
				flow.request.httpVersion,
				JSON.stringify(flow.request.headers),
				flow.request.body?.hash ?? null,
				flow.request.body?.size ?? null,
				flow.request.body?.truncated ? 1 : 0,
				flow.response?.status ?? null,
				flow.response?.httpVersion ?? null,
				flow.response === null ? null : JSON.stringify(flow.response.headers),
				flow.response?.mime ?? null,
				flow.response?.body?.hash ?? null,
				flow.response?.body?.size ?? null,
				flow.response?.body?.truncated ? 1 : 0,
				flow.response?.body?.unavailable ? 1 : 0,
				flow.error?.code ?? null,
				flow.error?.message ?? null,
				flow.scopeRevision,
				flow.createdAt,
			);
		return flow;
	}

	/** Links a flow to a parent (used when a browser-captured replay has a source flow). */
	setFlowParent(flowId: string, parentFlowId: string): void {
		this.db.prepare("UPDATE flows SET parent_flow_id = ? WHERE id = ?").run(parentFlowId, flowId);
	}

	/** Appends one captured WebSocket message to a flow and returns its per-flow sequence number. */
	insertFlowMessage(input: {
		flowId: string;
		direction: "sent" | "received";
		atMs: number;
		opcode: "text" | "binary";
		size: number;
		payloadHash: string | null;
		payloadTruncated: boolean;
	}): number {
		const row = this.db
			.prepare("SELECT COALESCE(MAX(seq), 0) AS max_seq FROM flow_messages WHERE flow_id = ?")
			.get(input.flowId) as Row;
		const seq = numberField(row, "max_seq") + 1;
		this.db
			.prepare(
				`INSERT INTO flow_messages(flow_id, seq, direction, at_ms, opcode, size, payload_hash, payload_truncated)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.run(
				input.flowId,
				seq,
				input.direction,
				input.atMs,
				input.opcode,
				input.size,
				input.payloadHash,
				input.payloadTruncated ? 1 : 0,
			);
		return seq;
	}

	/** Lists WebSocket messages of a flow after a sequence number, oldest first. */
	listFlowMessages(flowId: string, afterSeq: number, limit: number): FlowMessageRecord[] {
		const rows = this.db
			.prepare(
				`SELECT seq, direction, at_ms, opcode, size, payload_hash, payload_truncated
				FROM flow_messages WHERE flow_id = ? AND seq > ? ORDER BY seq ASC LIMIT ?`,
			)
			.all(flowId, afterSeq, limit) as Row[];
		return rows.map((row) => ({
			seq: numberField(row, "seq"),
			direction: stringField(row, "direction") as "sent" | "received",
			atMs: numberField(row, "at_ms"),
			opcode: stringField(row, "opcode") as "text" | "binary",
			size: numberField(row, "size"),
			payloadHash: nullableStringField(row, "payload_hash"),
			payloadTruncated: numberField(row, "payload_truncated") === 1,
		}));
	}

	/** Number of captured WebSocket messages for a flow. */
	countFlowMessages(flowId: string): number {
		const row = this.db.prepare("SELECT COUNT(*) AS count FROM flow_messages WHERE flow_id = ?").get(flowId) as Row;
		return numberField(row, "count");
	}

	/** Number of flows recorded from one source. */
	countFlowsBySource(source: FlowSource): number {
		const row = this.db.prepare("SELECT COUNT(*) AS count FROM flows WHERE source = ?").get(source) as Row;
		return numberField(row, "count");
	}

	/** Unreferenced artifact rows (hash and stored size) that no flow, message, or evidence references. */
	listUnreferencedArtifacts(): Array<{ hash: string; size: number }> {
		const rows = this.db
			.prepare(
				`SELECT hash, size FROM artifacts WHERE hash NOT IN (
					SELECT request_body_hash FROM flows WHERE request_body_hash IS NOT NULL
					UNION SELECT response_body_hash FROM flows WHERE response_body_hash IS NOT NULL
					UNION SELECT payload_hash FROM flow_messages WHERE payload_hash IS NOT NULL
					UNION SELECT ref FROM evidence_refs WHERE kind = 'artifact'
				) ORDER BY hash`,
			)
			.all() as Row[];
		return rows.map((row) => ({ hash: stringField(row, "hash"), size: numberField(row, "size") }));
	}

	/** Deletes an artifact row (file removal is the caller's job). */
	deleteArtifactRow(hash: string): void {
		this.db.prepare("DELETE FROM artifacts WHERE hash = ?").run(hash);
	}

	/** Tools that require user approval in the standalone runtime (engagement meta, user-managed). */
	getApprovalTools(): string[] {
		const raw = this.getMeta("approval_tools");
		if (raw === undefined) return [];
		try {
			const parsed = JSON.parse(raw) as unknown;
			if (Array.isArray(parsed)) return parsed.filter((item): item is string => typeof item === "string");
		} catch {
			// treat corrupt value as empty
		}
		return [];
	}

	/** Sets the approval-gated tool list. */
	setApprovalTools(tools: string[]): void {
		this.setMeta("approval_tools", JSON.stringify([...new Set(tools)]));
	}

	/** Returns whether the strict profile is enabled for this engagement. */
	getStrictMode(): boolean {
		return this.getMeta("strict_mode") === "1";
	}

	/** Enables or disables the strict profile. */
	setStrictMode(enabled: boolean): void {
		this.setMeta("strict_mode", enabled ? "1" : "0");
	}

	/** Records a credential profile name (its secret lives only in the macOS Keychain). */
	addCredentialProfile(name: string): void {
		this.db
			.prepare("INSERT INTO credential_profiles(name, created_at) VALUES (?, ?) ON CONFLICT(name) DO NOTHING")
			.run(name, Date.now());
	}

	/** Returns whether a credential profile name exists for this engagement. */
	hasCredentialProfile(name: string): boolean {
		const row = this.db.prepare("SELECT 1 AS present FROM credential_profiles WHERE name = ?").get(name) as
			| Row
			| undefined;
		return row !== undefined;
	}

	/** Lists credential profile names (never secrets) for this engagement. */
	listCredentialProfiles(): string[] {
		const rows = this.db.prepare("SELECT name FROM credential_profiles ORDER BY name ASC").all() as Row[];
		return rows.map((row) => stringField(row, "name"));
	}

	/** Removes a credential profile name; returns whether it existed. */
	removeCredentialProfile(name: string): boolean {
		const result = this.db.prepare("DELETE FROM credential_profiles WHERE name = ?").run(name);
		return Number(result.changes) > 0;
	}

	/** Replaces one user-created payload set. */
	setPayloadSet(name: string, items: string[]): void {
		this.db
			.prepare(
				`INSERT INTO payload_sets(name, created_at, items_json) VALUES (?, ?, ?)
				ON CONFLICT(name) DO UPDATE SET created_at = excluded.created_at, items_json = excluded.items_json`,
			)
			.run(name, Date.now(), JSON.stringify(items));
	}

	/** Reads a payload set's items, or undefined when the name does not exist. */
	getPayloadSet(name: string): string[] | undefined {
		const row = this.db.prepare("SELECT items_json FROM payload_sets WHERE name = ?").get(name) as Row | undefined;
		if (row === undefined) return undefined;
		try {
			const parsed = JSON.parse(stringField(row, "items_json")) as unknown;
			if (Array.isArray(parsed) && parsed.every((item) => typeof item === "string")) return parsed as string[];
		} catch {
			// fall through to corrupt error
		}
		throw new HienaError("internal", `Payload set is corrupt: ${name}`);
	}

	/** Lists payload set names and counts (never items). */
	listPayloadSets(): PayloadSetSummary[] {
		const rows = this.db
			.prepare("SELECT name, created_at, items_json FROM payload_sets ORDER BY name ASC")
			.all() as Row[];
		return rows.map((row) => {
			let count = 0;
			try {
				const parsed = JSON.parse(stringField(row, "items_json")) as unknown;
				if (Array.isArray(parsed)) count = parsed.length;
			} catch {
				// report zero for a corrupt row
			}
			return { name: stringField(row, "name"), count, createdAt: numberField(row, "created_at") };
		});
	}

	/** Removes a payload set; returns whether it existed. */
	removePayloadSet(name: string): boolean {
		const result = this.db.prepare("DELETE FROM payload_sets WHERE name = ?").run(name);
		return Number(result.changes) > 0;
	}

	getFlow(id: string): FlowRecord | undefined {
		const row = this.db.prepare("SELECT * FROM flows WHERE id = ?").get(id) as Row | undefined;
		return row === undefined ? undefined : flowFromRow(row);
	}

	searchFlows(
		filter: FlowSearchFilter,
		limitInput: number,
		cursor?: string,
	): { items: FlowSummary[]; nextCursor?: string } {
		const limit = clampLimit(limitInput, LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
		const conditions: string[] = [];
		const params: Array<string | number> = [];
		if (filter.source !== undefined) {
			conditions.push("source = ?");
			params.push(filter.source);
		}
		if (filter.hosts !== undefined && filter.hosts.length > 0) {
			conditions.push(`request_host IN (${filter.hosts.map(() => "?").join(", ")})`);
			for (const host of filter.hosts) params.push(host.toLowerCase());
		}
		if (filter.methods !== undefined && filter.methods.length > 0) {
			conditions.push(`request_method IN (${filter.methods.map(() => "?").join(", ")})`);
			for (const method of filter.methods) params.push(method.toUpperCase());
		}
		if (filter.statuses !== undefined && filter.statuses.length > 0) {
			const parts: string[] = [];
			for (const entry of filter.statuses) {
				if (typeof entry === "number") {
					parts.push("response_status = ?");
					params.push(entry);
				} else {
					parts.push("(response_status BETWEEN ? AND ?)");
					params.push(entry[0], entry[1]);
				}
			}
			conditions.push(`(${parts.join(" OR ")})`);
		}
		if (filter.mimePrefix !== undefined) {
			conditions.push("response_mime LIKE ? ESCAPE '\\'");
			const escaped = filter.mimePrefix.replace(/[\\%_]/g, (char) => `\\${char}`);
			params.push(`${escaped}%`);
		}
		if (filter.tab !== undefined) {
			conditions.push("tab_id = ?");
			params.push(filter.tab);
		}
		if (filter.parentFlowId !== undefined) {
			conditions.push("parent_flow_id = ?");
			params.push(filter.parentFlowId);
		}
		if (filter.sinceMs !== undefined) {
			conditions.push("started_at >= ?");
			params.push(filter.sinceMs);
		}
		if (filter.untilMs !== undefined) {
			conditions.push("started_at <= ?");
			params.push(filter.untilMs);
		}
		if (filter.urlText !== undefined && filter.urlText !== "") {
			conditions.push("instr(lower(request_url), lower(?)) > 0");
			params.push(filter.urlText);
		}
		if (cursor !== undefined) {
			const parsed = decodeCursor(cursor);
			conditions.push("(started_at < ? OR (started_at = ? AND id < ?))");
			params.push(parsed.startedAt, parsed.startedAt, parsed.id);
		}
		const where = conditions.length === 0 ? "" : `WHERE ${conditions.join(" AND ")}`;
		const statement = this.db.prepare(
			`SELECT id, source, parent_flow_id, tab_id, started_at, duration_ms, request_method, request_url,
				request_body_size, response_status, response_mime, response_body_size, error_code
			FROM flows ${where} ORDER BY started_at DESC, id DESC LIMIT ?`,
		);
		const rows = statement.all(...params, limit + 1) as Row[];
		const hasMore = rows.length > limit;
		const page = hasMore ? rows.slice(0, limit) : rows;
		const items = page.map((row) => {
			const summary: FlowSummary = {
				id: stringField(row, "id"),
				source: stringField(row, "source") as FlowSource,
				method: stringField(row, "request_method"),
				url: stringField(row, "request_url"),
				status: nullableNumberField(row, "response_status"),
				mime: nullableStringField(row, "response_mime"),
				requestSize: nullableNumberField(row, "request_body_size") ?? 0,
				responseSize: nullableNumberField(row, "response_body_size"),
				startedAt: numberField(row, "started_at"),
				durationMs: nullableNumberField(row, "duration_ms"),
			};
			const tabId = nullableStringField(row, "tab_id");
			if (tabId !== null) summary.tab = tabId;
			const parent = nullableStringField(row, "parent_flow_id");
			if (parent !== null) summary.parentFlowId = parent;
			const errorCode = nullableStringField(row, "error_code");
			if (errorCode !== null) summary.errorCode = errorCode;
			return summary;
		});
		const last = page.at(-1);
		const nextCursor =
			hasMore && last !== undefined
				? encodeCursor({ startedAt: numberField(last, "started_at"), id: stringField(last, "id") })
				: undefined;
		return nextCursor === undefined ? { items } : { items, nextCursor };
	}

	recordArtifact(hash: string, size: number, mime: string | null): void {
		this.db
			.prepare("INSERT OR IGNORE INTO artifacts(hash, size, mime, created_at) VALUES (?, ?, ?, ?)")
			.run(hash, size, mime, Date.now());
	}

	artifactExists(hash: string): boolean {
		const row = this.db.prepare("SELECT 1 AS present FROM artifacts WHERE hash = ?").get(hash) as Row | undefined;
		return row !== undefined;
	}

	/** Reads one artifact's metadata, or undefined when the hash has no row. */
	getArtifact(hash: string): { hash: string; size: number; mime: string | null } | undefined {
		const row = this.db.prepare("SELECT hash, size, mime FROM artifacts WHERE hash = ?").get(hash) as Row | undefined;
		if (row === undefined) return undefined;
		return {
			hash: stringField(row, "hash"),
			size: numberField(row, "size"),
			mime: nullableStringField(row, "mime"),
		};
	}

	createEvidence(titleInput: string, noteInput: string, refs: EvidenceRef[]): EvidenceRecord {
		const title = titleInput.trim();
		const note = noteInput;
		if (title === "") throw new HienaError("invalid_arguments", "Evidence title must not be empty");
		if (refs.length === 0)
			throw new HienaError("invalid_arguments", "Evidence requires at least one flow or artifact");
		for (const ref of refs) {
			this.requireRefExists(ref);
		}
		const evidenceId = newId("evd");
		const createdAt = Date.now();
		const digest = createHash("sha256")
			.update(JSON.stringify({ title, note, refs: refs.map((ref) => [ref.kind, ref.ref]) }))
			.digest("hex");
		this.transaction(() => {
			this.db
				.prepare(
					"INSERT INTO evidence(evidence_id, created_at, title, note, digest, created_by) VALUES (?, ?, ?, ?, ?, ?)",
				)
				.run(evidenceId, createdAt, title, note, digest, "agent");
			const insertRef = this.db.prepare(
				"INSERT INTO evidence_refs(evidence_id, seq, kind, ref) VALUES (?, ?, ?, ?)",
			);
			refs.forEach((ref, index) => {
				insertRef.run(evidenceId, index, ref.kind, ref.ref);
			});
		});
		return { evidenceId, title, note, refs: refs.map((ref) => ({ ...ref })), digest, createdAt, createdBy: "agent" };
	}

	getEvidence(evidenceId: string): EvidenceRecord | undefined {
		const row = this.db.prepare("SELECT * FROM evidence WHERE evidence_id = ?").get(evidenceId) as Row | undefined;
		if (row === undefined) return undefined;
		const refs = this.evidenceRefs(evidenceId);
		return {
			evidenceId: stringField(row, "evidence_id"),
			title: stringField(row, "title"),
			note: stringField(row, "note"),
			refs,
			digest: stringField(row, "digest"),
			createdAt: numberField(row, "created_at"),
			createdBy: "agent",
		};
	}

	listEvidence(options: { flowId?: string; findingId?: string; limit?: number }): EvidenceRecord[] {
		const limit = clampLimit(options.limit, LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
		let ids: string[];
		if (options.flowId !== undefined) {
			const rows = this.db
				.prepare(
					`SELECT e.evidence_id FROM evidence e JOIN evidence_refs r ON r.evidence_id = e.evidence_id
					WHERE r.kind = 'flow' AND r.ref = ? ORDER BY e.created_at DESC, e.evidence_id DESC LIMIT ?`,
				)
				.all(options.flowId, limit) as Row[];
			ids = rows.map((row) => stringField(row, "evidence_id"));
		} else if (options.findingId !== undefined) {
			const rows = this.db
				.prepare(
					`SELECT e.evidence_id FROM evidence e JOIN finding_evidence f ON f.evidence_id = e.evidence_id
					WHERE f.finding_id = ? ORDER BY e.created_at DESC, e.evidence_id DESC LIMIT ?`,
				)
				.all(options.findingId, limit) as Row[];
			ids = rows.map((row) => stringField(row, "evidence_id"));
		} else {
			const rows = this.db
				.prepare("SELECT evidence_id FROM evidence ORDER BY created_at DESC, evidence_id DESC LIMIT ?")
				.all(limit) as Row[];
			ids = rows.map((row) => stringField(row, "evidence_id"));
		}
		const records: EvidenceRecord[] = [];
		for (const id of ids) {
			const record = this.getEvidence(id);
			if (record !== undefined) records.push(record);
		}
		return records;
	}

	/** Lists every evidence record, oldest first (used by report exports). */
	listAllEvidence(): EvidenceRecord[] {
		const rows = this.db
			.prepare("SELECT evidence_id FROM evidence ORDER BY created_at ASC, evidence_id ASC")
			.all() as Row[];
		const records: EvidenceRecord[] = [];
		for (const row of rows) {
			const record = this.getEvidence(stringField(row, "evidence_id"));
			if (record !== undefined) records.push(record);
		}
		return records;
	}

	createFinding(input: {
		title: string;
		severity: FindingSeverity;
		category?: string;
		cwe?: string;
		targetUrl?: string;
		summary: string;
		steps: string[];
		evidenceIds?: string[];
	}): FindingRecord {
		const title = input.title.trim();
		if (title === "") throw new HienaError("invalid_arguments", "Finding title must not be empty");
		if (!SEVERITIES.includes(input.severity))
			throw new HienaError("invalid_arguments", `Invalid severity: ${input.severity}`);
		const evidenceIds = [...new Set(input.evidenceIds ?? [])];
		for (const evidenceId of evidenceIds) this.requireEvidenceExists(evidenceId);
		const findingId = newId("fnd");
		const now = Date.now();
		this.transaction(() => {
			this.db
				.prepare(
					`INSERT INTO findings(finding_id, created_at, updated_at, title, severity, category, cwe, target_url, summary, steps_json, status, validation_id, created_by)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'hypothesis', NULL, 'agent')`,
				)
				.run(
					findingId,
					now,
					now,
					title,
					input.severity,
					input.category ?? null,
					input.cwe ?? null,
					input.targetUrl ?? null,
					input.summary,
					JSON.stringify(input.steps),
				);
			const insert = this.db.prepare(
				"INSERT INTO finding_evidence(finding_id, evidence_id, added_at) VALUES (?, ?, ?)",
			);
			for (const evidenceId of evidenceIds) insert.run(findingId, evidenceId, now);
		});
		const created = this.getFinding(findingId);
		if (created === undefined) throw new HienaError("internal", "Finding insert did not persist");
		return created;
	}

	getFinding(findingId: string): FindingRecord | undefined {
		const row = this.db.prepare("SELECT * FROM findings WHERE finding_id = ?").get(findingId) as Row | undefined;
		if (row === undefined) return undefined;
		const evidenceRows = this.db
			.prepare(
				"SELECT evidence_id FROM finding_evidence WHERE finding_id = ? ORDER BY added_at ASC, evidence_id ASC",
			)
			.all(findingId) as Row[];
		const stepsRaw = JSON.parse(stringField(row, "steps_json")) as unknown;
		const steps = Array.isArray(stepsRaw) ? stepsRaw.filter((item): item is string => typeof item === "string") : [];
		return {
			findingId: stringField(row, "finding_id"),
			title: stringField(row, "title"),
			severity: stringField(row, "severity") as FindingSeverity,
			category: nullableStringField(row, "category"),
			cwe: nullableStringField(row, "cwe"),
			targetUrl: nullableStringField(row, "target_url"),
			summary: stringField(row, "summary"),
			steps,
			status: stringField(row, "status") as FindingStatus,
			evidenceIds: evidenceRows.map((evidenceRow) => stringField(evidenceRow, "evidence_id")),
			validationId: nullableStringField(row, "validation_id"),
			createdAt: numberField(row, "created_at"),
			updatedAt: numberField(row, "updated_at"),
			createdBy: stringField(row, "created_by") as "agent" | "user",
		};
	}

	updateFinding(input: {
		findingId: string;
		patch?: {
			title?: string;
			severity?: FindingSeverity;
			category?: string;
			cwe?: string;
			targetUrl?: string;
			summary?: string;
			steps?: string[];
			status?: "hypothesis" | "reproduced" | "rejected";
		};
		addEvidence?: string[];
		removeEvidence?: string[];
	}): FindingRecord {
		const current = this.getFinding(input.findingId);
		if (current === undefined) throw new HienaError("finding_not_found", `Finding not found: ${input.findingId}`);
		const patch = input.patch ?? {};
		if ((patch as { status?: string }).status === "verified") {
			throw new HienaError("invalid_arguments", "verified is set only by finding_verify");
		}
		const nextTitle = patch.title?.trim() ?? current.title;
		if (nextTitle === "") throw new HienaError("invalid_arguments", "Finding title must not be empty");
		if (patch.severity !== undefined && !SEVERITIES.includes(patch.severity)) {
			throw new HienaError("invalid_arguments", `Invalid severity: ${patch.severity}`);
		}
		if (patch.status !== undefined && !["hypothesis", "reproduced", "rejected"].includes(patch.status)) {
			throw new HienaError("invalid_arguments", `Invalid finding status: ${patch.status}`);
		}
		const evidenceSet = new Set(current.evidenceIds);
		for (const id of input.addEvidence ?? []) {
			this.requireEvidenceExists(id);
			evidenceSet.add(id);
		}
		for (const id of input.removeEvidence ?? []) evidenceSet.delete(id);
		const nextStatus = patch.status ?? current.status;
		if (nextStatus === "reproduced" && evidenceSet.size === 0) {
			throw new HienaError("invalid_arguments", "A reproduced finding requires at least one evidence record");
		}
		const now = Date.now();
		const clearValidation = current.status === "verified" && nextStatus !== "verified";
		this.transaction(() => {
			this.db
				.prepare(
					`UPDATE findings SET updated_at = ?, title = ?, severity = ?, category = ?, cwe = ?, target_url = ?,
					summary = ?, steps_json = ?, status = ?, validation_id = ? WHERE finding_id = ?`,
				)
				.run(
					now,
					nextTitle,
					patch.severity ?? current.severity,
					patch.category ?? current.category,
					patch.cwe ?? current.cwe,
					patch.targetUrl ?? current.targetUrl,
					patch.summary ?? current.summary,
					JSON.stringify(patch.steps ?? current.steps),
					nextStatus,
					clearValidation ? null : current.validationId,
					input.findingId,
				);
			const insert = this.db.prepare(
				"INSERT OR IGNORE INTO finding_evidence(finding_id, evidence_id, added_at) VALUES (?, ?, ?)",
			);
			for (const id of input.addEvidence ?? []) insert.run(input.findingId, id, now);
			const remove = this.db.prepare("DELETE FROM finding_evidence WHERE finding_id = ? AND evidence_id = ?");
			for (const id of input.removeEvidence ?? []) remove.run(input.findingId, id);
		});
		const updated = this.getFinding(input.findingId);
		if (updated === undefined) throw new HienaError("internal", "Finding update did not persist");
		return updated;
	}

	listFindings(
		filter: { status?: FindingStatus; severity?: FindingSeverity; text?: string },
		limitInput: number,
	): FindingRecord[] {
		const limit = clampLimit(limitInput, LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
		const rows = this.db
			.prepare("SELECT finding_id FROM findings ORDER BY created_at DESC, finding_id DESC")
			.all() as Row[];
		const results: FindingRecord[] = [];
		const text = filter.text?.toLowerCase();
		for (const row of rows) {
			const finding = this.getFinding(stringField(row, "finding_id"));
			if (finding === undefined) continue;
			if (filter.status !== undefined && finding.status !== filter.status) continue;
			if (filter.severity !== undefined && finding.severity !== filter.severity) continue;
			if (
				text !== undefined &&
				text !== "" &&
				!`${finding.title}\n${finding.summary}\n${finding.category ?? ""}`.toLowerCase().includes(text)
			) {
				continue;
			}
			results.push(finding);
			if (results.length >= limit) break;
		}
		return results;
	}

	/** Lists every finding, oldest first (used by report exports). */
	listAllFindings(): FindingRecord[] {
		const rows = this.db
			.prepare("SELECT finding_id FROM findings ORDER BY created_at ASC, finding_id ASC")
			.all() as Row[];
		const results: FindingRecord[] = [];
		for (const row of rows) {
			const finding = this.getFinding(stringField(row, "finding_id"));
			if (finding !== undefined) results.push(finding);
		}
		return results;
	}

	insertValidation(input: {
		findingId: string;
		sourceFlowId: string;
		replayFlowId: string;
		check: ValidationCheck;
		passed: boolean;
		detail: string;
	}): ValidationRecord {
		const finding = this.getFinding(input.findingId);
		if (finding === undefined) throw new HienaError("finding_not_found", `Finding not found: ${input.findingId}`);
		const validationId = newId("val");
		const createdAt = Date.now();
		this.transaction(() => {
			this.db
				.prepare(
					`INSERT INTO validations(validation_id, finding_id, created_at, source_flow_id, replay_flow_id, check_json, passed, detail)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
				)
				.run(
					validationId,
					input.findingId,
					createdAt,
					input.sourceFlowId,
					input.replayFlowId,
					JSON.stringify(input.check),
					input.passed ? 1 : 0,
					input.detail,
				);
			if (input.passed) {
				this.db
					.prepare(
						"UPDATE findings SET status = 'verified', validation_id = ?, updated_at = ? WHERE finding_id = ?",
					)
					.run(validationId, createdAt, input.findingId);
			}
		});
		return {
			validationId,
			findingId: input.findingId,
			createdAt,
			sourceFlowId: input.sourceFlowId,
			replayFlowId: input.replayFlowId,
			check: input.check,
			passed: input.passed,
			detail: input.detail,
		};
	}

	/** Reads one validation record by id, or undefined when missing. */
	getValidation(validationId: string): ValidationRecord | undefined {
		const row = this.db.prepare("SELECT * FROM validations WHERE validation_id = ?").get(validationId) as
			| Row
			| undefined;
		if (row === undefined) return undefined;
		let check: ValidationCheck;
		try {
			check = JSON.parse(stringField(row, "check_json")) as ValidationCheck;
		} catch {
			throw new HienaError("internal", `Validation is corrupt: ${validationId}`);
		}
		return {
			validationId: stringField(row, "validation_id"),
			findingId: stringField(row, "finding_id"),
			createdAt: numberField(row, "created_at"),
			sourceFlowId: stringField(row, "source_flow_id"),
			replayFlowId: stringField(row, "replay_flow_id"),
			check,
			passed: numberField(row, "passed") === 1,
			detail: stringField(row, "detail"),
		};
	}

	appendAudit(input: AuditInput): number {
		const result = this.db
			.prepare(
				`INSERT INTO audit_events(at, actor, action, session_id, tool_call_id, args_redacted_json, decision, error_code, scope_revision, detail_json)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			)
			.run(
				input.at,
				input.actor,
				input.action,
				input.sessionId ?? null,
				input.toolCallId ?? null,
				input.argsRedactedJson ?? null,
				input.decision ?? null,
				input.errorCode ?? null,
				input.scopeRevision ?? null,
				input.detail === undefined || input.detail === null ? null : JSON.stringify(input.detail),
			);
		return Number(result.lastInsertRowid);
	}

	listAudit(): AuditRecord[] {
		const rows = this.db.prepare("SELECT * FROM audit_events ORDER BY seq ASC").all() as Row[];
		return rows.map((row) => {
			const detailRaw = nullableStringField(row, "detail_json");
			const record: AuditRecord = {
				seq: numberField(row, "seq"),
				at: numberField(row, "at"),
				actor: stringField(row, "actor") as AuditRecord["actor"],
				action: stringField(row, "action"),
				sessionId: nullableStringField(row, "session_id"),
				toolCallId: nullableStringField(row, "tool_call_id"),
				argsRedactedJson: nullableStringField(row, "args_redacted_json"),
				decision: nullableStringField(row, "decision"),
				errorCode: nullableStringField(row, "error_code"),
				scopeRevision: nullableNumberField(row, "scope_revision"),
			};
			if (detailRaw !== null) record.detail = JSON.parse(detailRaw) as Record<string, unknown>;
			return record;
		});
	}

	private evidenceRefs(evidenceId: string): EvidenceRef[] {
		const rows = this.db
			.prepare("SELECT kind, ref FROM evidence_refs WHERE evidence_id = ? ORDER BY seq ASC")
			.all(evidenceId) as Row[];
		return rows.map((row) => ({
			kind: stringField(row, "kind") as EvidenceRef["kind"],
			ref: stringField(row, "ref"),
		}));
	}

	private requireRefExists(ref: EvidenceRef): void {
		if (ref.kind === "flow") {
			if (this.getFlow(ref.ref) === undefined) throw new HienaError("flow_not_found", `Flow not found: ${ref.ref}`);
			return;
		}
		if (ref.kind === "artifact") {
			if (!this.artifactExists(ref.ref)) throw new HienaError("invalid_arguments", `Artifact not found: ${ref.ref}`);
			return;
		}
		throw new HienaError("invalid_arguments", `Unknown evidence ref kind: ${String(ref.kind)}`);
	}

	private requireEvidenceExists(evidenceId: string): void {
		if (this.getEvidence(evidenceId) === undefined) {
			throw new HienaError("evidence_not_found", `Evidence not found: ${evidenceId}`);
		}
	}
}

function flowFromRow(row: Row): FlowRecord {
	const requestHeaders = parseHeadersJson(stringField(row, "request_headers_json"));
	const responseStatus = nullableNumberField(row, "response_status");
	const responseHeadersRaw = nullableStringField(row, "response_headers_json");
	const errorCode = nullableStringField(row, "error_code");
	const responseBodyHash = nullableStringField(row, "response_body_hash");
	const requestBodyHash = nullableStringField(row, "request_body_hash");
	const requestBodySize = nullableNumberField(row, "request_body_size");
	const responseBodySize = nullableNumberField(row, "response_body_size");
	return {
		id: stringField(row, "id"),
		source: stringField(row, "source") as FlowSource,
		parentFlowId: nullableStringField(row, "parent_flow_id"),
		tabId: nullableStringField(row, "tab_id"),
		startedAt: numberField(row, "started_at"),
		durationMs: nullableNumberField(row, "duration_ms"),
		request: {
			method: stringField(row, "request_method"),
			url: stringField(row, "request_url"),
			host: stringField(row, "request_host"),
			port: numberField(row, "request_port"),
			path: stringField(row, "request_path"),
			httpVersion: nullableStringField(row, "request_http_version"),
			headers: requestHeaders,
			body:
				requestBodyHash === null && requestBodySize === null
					? null
					: {
							hash: requestBodyHash,
							size: requestBodySize,
							truncated: numberField(row, "request_body_truncated") === 1,
							unavailable: false,
						},
		},
		response:
			responseStatus === null && responseHeadersRaw === null
				? null
				: {
						status: responseStatus,
						httpVersion: nullableStringField(row, "response_http_version"),
						mime: nullableStringField(row, "response_mime"),
						headers: responseHeadersRaw === null ? [] : parseHeadersJson(responseHeadersRaw),
						body:
							responseBodyHash === null && responseBodySize === null
								? null
								: {
										hash: responseBodyHash,
										size: responseBodySize,
										truncated: numberField(row, "response_body_truncated") === 1,
										unavailable: numberField(row, "response_body_unavailable") === 1,
									},
					},
		error: errorCode === null ? null : { code: errorCode, message: nullableStringField(row, "error_message") ?? "" },
		scopeRevision: numberField(row, "scope_revision"),
		createdAt: numberField(row, "created_at"),
	};
}

function parseHeadersJson(raw: string): HeaderPair[] {
	const parsed = JSON.parse(raw) as unknown;
	if (!Array.isArray(parsed)) return [];
	const headers: HeaderPair[] = [];
	for (const entry of parsed) {
		if (!Array.isArray(entry) || entry.length !== 2) continue;
		const [name, value] = entry;
		if (typeof name === "string" && typeof value === "string") headers.push([name, value]);
	}
	return headers;
}

function encodeCursor(cursor: { startedAt: number; id: string }): string {
	return Buffer.from(JSON.stringify(cursor), "utf8").toString("base64url");
}

function decodeCursor(cursor: string): { startedAt: number; id: string } {
	try {
		const parsed = JSON.parse(Buffer.from(cursor, "base64url").toString("utf8")) as unknown;
		if (
			typeof parsed === "object" &&
			parsed !== null &&
			typeof (parsed as { startedAt?: unknown }).startedAt === "number" &&
			typeof (parsed as { id?: unknown }).id === "string"
		) {
			return { startedAt: (parsed as { startedAt: number }).startedAt, id: (parsed as { id: string }).id };
		}
	} catch {
		// fall through
	}
	throw new HienaError("invalid_arguments", "Invalid flow search cursor");
}

function stringField(row: Row, key: string): string {
	const value = row[key];
	if (typeof value !== "string") throw new HienaError("internal", `Store column ${key} is not a string`);
	return value;
}

function nullableStringField(row: Row, key: string): string | null {
	const value = row[key];
	if (value === null || value === undefined) return null;
	if (typeof value !== "string") throw new HienaError("internal", `Store column ${key} is not a string or null`);
	return value;
}

function numberField(row: Row, key: string): number {
	const value = row[key];
	if (typeof value !== "number") throw new HienaError("internal", `Store column ${key} is not a number`);
	return value;
}

function nullableNumberField(row: Row, key: string): number | null {
	const value = row[key];
	if (value === null || value === undefined) return null;
	if (typeof value !== "number") throw new HienaError("internal", `Store column ${key} is not a number or null`);
	return value;
}
