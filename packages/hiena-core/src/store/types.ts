// Domain types for flows, evidence, findings, validations, and audit entries.

/** Ordered HTTP header pair; names keep their original case. */
export type HeaderPair = [name: string, value: string];

/** Where a flow was captured or produced. */
export type FlowSource = "browser" | "proxy" | "http" | "replay";

/** Stored body metadata referencing a content-addressed artifact. */
export interface StoredBody {
	hash: string | null;
	size: number | null;
	truncated: boolean;
	unavailable: boolean;
}

export interface StoredRequest {
	method: string;
	url: string;
	host: string;
	port: number;
	path: string;
	httpVersion: string | null;
	headers: HeaderPair[];
	body: StoredBody | null;
}

export interface StoredResponse {
	status: number | null;
	httpVersion: string | null;
	mime: string | null;
	headers: HeaderPair[];
	body: StoredBody | null;
}

export interface FlowError {
	code: string;
	message: string;
}

/** One completed request/response exchange, raw headers on disk. */
export interface FlowRecord {
	id: string;
	source: FlowSource;
	parentFlowId: string | null;
	tabId: string | null;
	startedAt: number;
	durationMs: number | null;
	request: StoredRequest;
	response: StoredResponse | null;
	error: FlowError | null;
	scopeRevision: number;
	createdAt: number;
}

/** Compact flow row returned by search. */
export interface FlowSummary {
	id: string;
	source: FlowSource;
	method: string;
	url: string;
	status: number | null;
	mime: string | null;
	requestSize: number;
	responseSize: number | null;
	startedAt: number;
	durationMs: number | null;
	tab?: string;
	parentFlowId?: string;
	errorCode?: string;
}

export interface FlowSearchFilter {
	source?: FlowSource;
	hosts?: string[];
	methods?: string[];
	statuses?: Array<number | [number, number]>;
	mimePrefix?: string;
	tab?: string;
	parentFlowId?: string;
	sinceMs?: number;
	untilMs?: number;
	urlText?: string;
}

/** Summary of one user-created payload set (items stay in the store). */
export interface PayloadSetSummary {
	name: string;
	count: number;
	createdAt: number;
}

export interface FlowMessageRecord {
	seq: number;
	direction: "sent" | "received";
	atMs: number;
	opcode: "text" | "binary";
	size: number;
	payloadHash: string | null;
	payloadTruncated: boolean;
}

export type EvidenceRefKind = "flow" | "artifact";

export interface EvidenceRef {
	kind: EvidenceRefKind;
	ref: string;
}

export interface EvidenceRecord {
	evidenceId: string;
	title: string;
	note: string;
	refs: EvidenceRef[];
	digest: string;
	createdAt: number;
	createdBy: "agent";
}

export type FindingSeverity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "hypothesis" | "reproduced" | "verified" | "rejected";

export interface FindingRecord {
	findingId: string;
	title: string;
	severity: FindingSeverity;
	category: string | null;
	cwe: string | null;
	targetUrl: string | null;
	summary: string;
	steps: string[];
	status: FindingStatus;
	evidenceIds: string[];
	validationId: string | null;
	createdAt: number;
	updatedAt: number;
	createdBy: "agent" | "user";
}

/** Deterministic checks accepted by `finding_verify`. */
export type ValidationCheck =
	| { kind: "status"; equals: number }
	| { kind: "header_contains"; name: string; value: string }
	| { kind: "body_contains"; text: string }
	| { kind: "json_equals"; pointer: string; value: JsonValue };

/** Minimal JSON value type used by stored JSON payloads. */
export type JsonValue = string | number | boolean | null | JsonValue[] | { [key: string]: JsonValue };

export interface ValidationRecord {
	validationId: string;
	findingId: string;
	createdAt: number;
	sourceFlowId: string;
	replayFlowId: string;
	check: ValidationCheck;
	passed: boolean;
	detail: string;
}

export type AuditActor = "agent" | "user" | "system";

export interface AuditInput {
	at: number;
	actor: AuditActor;
	action: string;
	sessionId?: string | null;
	toolCallId?: string | null;
	argsRedactedJson?: string | null;
	decision?: string | null;
	errorCode?: string | null;
	scopeRevision?: number | null;
	detail?: Record<string, unknown> | null;
}

export interface AuditRecord extends AuditInput {
	seq: number;
}
