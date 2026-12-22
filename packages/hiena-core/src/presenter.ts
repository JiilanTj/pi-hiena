// Model-visible presentation of flows, evidence, and findings: fixed redaction and bounded previews.

import { clampLimit, LIMITS } from "./limits.ts";
import type { ArtifactStore } from "./store/artifacts.ts";
import { redactHeaders } from "./store/redaction.ts";
import type { EvidenceRecord, FindingRecord, FlowRecord, HeaderPair, JsonValue, StoredBody } from "./store/types.ts";

export interface PresentedBodyPreview {
	kind: "text" | "binary";
	text?: string;
	size: number;
	mime?: string | null;
	truncated?: boolean;
	artifactHash?: string;
}

export interface PresentedFlowResult {
	flowId: string;
	request: { method: string; url: string; headers: HeaderPair[] };
	response?: {
		status: number;
		mime: string | null;
		size: number;
		headers: HeaderPair[];
		bodyPreview?: PresentedBodyPreview;
		bodyUnavailable?: true;
	};
	error?: { code: string; message: string };
}

export interface PresentedFlowDetails {
	id: string;
	source: string;
	parentFlowId?: string;
	tab?: string;
	startedAt: number;
	durationMs: number | null;
	scopeRevision: number;
	wsMessageCount?: number;
	request: {
		method: string;
		url: string;
		httpVersion?: string;
		headers: HeaderPair[];
		body?: PresentedBodyPreview;
	};
	response: {
		status: number | null;
		httpVersion?: string;
		mime: string | null;
		headers: HeaderPair[];
		body?: PresentedBodyPreview;
		bodyUnavailable?: true;
	};
	error?: { code: string; message: string };
}

export interface PresentedEvidence {
	evidenceId: string;
	title: string;
	note: string;
	flowIds: string[];
	artifactHashes: string[];
	createdAt: number;
}

export interface PresentedFinding {
	findingId: string;
	title: string;
	severity: string;
	category?: string;
	cwe?: string;
	targetUrl?: string;
	summary: string;
	steps: string[];
	status: string;
	evidenceIds: string[];
	validationId?: string;
	createdAt: number;
	updatedAt: number;
}

/** Reads a stored body and builds its redacted, bounded preview. */
export async function presentBody(
	body: StoredBody | null,
	mime: string | null,
	artifacts: ArtifactStore,
	bodyLimitInput?: number,
): Promise<PresentedBodyPreview | undefined> {
	if (body === null) return undefined;
	if (body.unavailable || body.hash === null) return undefined;
	const limit = clampLimit(bodyLimitInput, LIMITS.bodyPreviewDefault, 1, LIMITS.bodyPreviewMax);
	const bytes = await artifacts.read(body.hash);
	if (bytes === null) return undefined;
	const size = body.size ?? bytes.length;
	if (isTextMime(mime, bytes)) {
		const text = bytes.toString("utf8");
		const cut = text.length > limit;
		return {
			kind: "text",
			text: cut ? text.slice(0, limit) : text,
			size,
			truncated: body.truncated || cut,
			artifactHash: body.hash,
		};
	}
	return {
		kind: "binary",
		size,
		mime,
		artifactHash: body.hash,
	};
}

/** Returns true when bytes with the given MIME should be treated as text. */
export function isTextMime(mime: string | null, bytes: Buffer): boolean {
	if (mime !== null) {
		const lower = mime.toLowerCase();
		if (lower.startsWith("text/")) return true;
		if (
			lower.includes("json") ||
			lower.includes("javascript") ||
			lower.includes("xml") ||
			lower.includes("x-www-form-urlencoded") ||
			lower.includes("graphql") ||
			lower === "image/svg+xml"
		) {
			return true;
		}
		if (
			lower.startsWith("image/") ||
			lower.startsWith("audio/") ||
			lower.startsWith("video/") ||
			lower.startsWith("font/")
		) {
			return false;
		}
		if (lower === "application/pdf" || lower === "application/zip" || lower === "application/octet-stream")
			return false;
	}
	for (const byte of bytes.subarray(0, Math.min(bytes.length, 1024))) {
		if (byte === 0) return false;
	}
	return true;
}

/** Builds the compact FlowResult returned by http_send and flow_replay. */
export async function presentFlowResult(
	flow: FlowRecord,
	artifacts: ArtifactStore,
	extraHeaders: readonly string[],
	bodyLimitInput?: number,
): Promise<PresentedFlowResult> {
	const result: PresentedFlowResult = {
		flowId: flow.id,
		request: {
			method: flow.request.method,
			url: flow.request.url,
			headers: redactHeaders(flow.request.headers, extraHeaders),
		},
	};
	if (flow.response !== null) {
		const response: NonNullable<PresentedFlowResult["response"]> = {
			status: flow.response.status ?? 0,
			mime: flow.response.mime,
			size: flow.response.body?.size ?? 0,
			headers: redactHeaders(flow.response.headers, extraHeaders),
		};
		const preview = await presentBody(flow.response.body, flow.response.mime, artifacts, bodyLimitInput);
		if (preview !== undefined) response.bodyPreview = preview;
		else if (flow.response.body?.unavailable === true) response.bodyUnavailable = true;
		result.response = response;
	}
	if (flow.error !== null) result.error = { code: flow.error.code, message: flow.error.message };
	return result;
}

/** Builds the full flow detail returned by flow_get and the CLI. */
export async function presentFlowDetails(
	flow: FlowRecord,
	artifacts: ArtifactStore,
	extraHeaders: readonly string[],
	bodyLimitInput?: number,
): Promise<PresentedFlowDetails> {
	const requestBody = await presentBody(flow.request.body, null, artifacts, bodyLimitInput);
	const responseBody =
		flow.response === null
			? undefined
			: await presentBody(flow.response.body, flow.response.mime, artifacts, bodyLimitInput);
	const details: PresentedFlowDetails = {
		id: flow.id,
		source: flow.source,
		startedAt: flow.startedAt,
		durationMs: flow.durationMs,
		scopeRevision: flow.scopeRevision,
		request: {
			method: flow.request.method,
			url: flow.request.url,
			...(flow.request.httpVersion === null ? {} : { httpVersion: flow.request.httpVersion }),
			headers: redactHeaders(flow.request.headers, extraHeaders),
			...(requestBody === undefined ? {} : { body: requestBody }),
		},
		response: {
			status: flow.response?.status ?? null,
			...(flow.response?.httpVersion == null ? {} : { httpVersion: flow.response.httpVersion }),
			mime: flow.response?.mime ?? null,
			headers: redactHeaders(flow.response?.headers ?? [], extraHeaders),
			...(responseBody === undefined ? {} : { body: responseBody }),
			...(flow.response?.body?.unavailable === true ? { bodyUnavailable: true } : {}),
		},
	};
	if (flow.parentFlowId !== null) details.parentFlowId = flow.parentFlowId;
	if (flow.tabId !== null) details.tab = flow.tabId;
	if (flow.error !== null) details.error = { code: flow.error.code, message: flow.error.message };
	return details;
}

/** Maps an evidence record to the tool-facing shape. */
export function presentEvidence(evidence: EvidenceRecord): PresentedEvidence {
	return {
		evidenceId: evidence.evidenceId,
		title: evidence.title,
		note: evidence.note,
		flowIds: evidence.refs.filter((ref) => ref.kind === "flow").map((ref) => ref.ref),
		artifactHashes: evidence.refs.filter((ref) => ref.kind === "artifact").map((ref) => ref.ref),
		createdAt: evidence.createdAt,
	};
}

/** Maps a finding record to the tool-facing shape. */
export function presentFinding(finding: FindingRecord): PresentedFinding {
	return {
		findingId: finding.findingId,
		title: finding.title,
		severity: finding.severity,
		...(finding.category === null ? {} : { category: finding.category }),
		...(finding.cwe === null ? {} : { cwe: finding.cwe }),
		...(finding.targetUrl === null ? {} : { targetUrl: finding.targetUrl }),
		summary: finding.summary,
		steps: [...finding.steps],
		status: finding.status,
		evidenceIds: [...finding.evidenceIds],
		...(finding.validationId === null ? {} : { validationId: finding.validationId }),
		createdAt: finding.createdAt,
		updatedAt: finding.updatedAt,
	};
}

export type { JsonValue };
