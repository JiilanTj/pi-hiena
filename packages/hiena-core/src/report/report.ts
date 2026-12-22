// Redacted-by-default engagement reports (Markdown and JSON) written to the engagement exports directory.

import { join } from "node:path";
import type { Engagement } from "../engagement.ts";
import { HienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import { engagementPaths, ensureDirectory0700, writePrivateFileAtomic } from "../paths.ts";
import { isTextMime, type PresentedFinding, presentBody, presentFinding } from "../presenter.ts";
import { redactHeaders } from "../store/redaction.ts";
import type { EvidenceRecord, FlowRecord, HeaderPair, StoredBody, ValidationRecord } from "../store/types.ts";

export type ReportFormat = "markdown" | "json";

export interface ReportOptions {
	format?: ReportFormat;
	raw?: boolean;
	findingIds?: string[];
	out?: string;
	/** Overrides the generation timestamp (tests). */
	now?: number;
}

export interface ReportResult {
	fileName: string;
	file: string;
	format: ReportFormat;
	raw: boolean;
	findings: number;
	evidence: number;
	flows: number;
	artifacts: number;
	bytes: number;
}

export interface ReportBody {
	kind: "text" | "binary" | "unavailable";
	size: number;
	mime: string | null;
	encoding?: "utf8" | "base64";
	data?: string;
	truncated: boolean;
	artifactHash?: string;
}

export interface ReportFlow {
	id: string;
	source: string;
	parentFlowId?: string;
	tab?: string;
	startedAt: number;
	durationMs: number | null;
	scopeRevision: number;
	request: {
		method: string;
		url: string;
		httpVersion?: string;
		headers: HeaderPair[];
		body?: ReportBody;
	};
	response: {
		status: number | null;
		httpVersion?: string;
		mime: string | null;
		headers: HeaderPair[];
		body?: ReportBody;
	};
	error?: { code: string; message: string };
}

export interface ReportFinding extends PresentedFinding {
	validation?: ValidationRecord;
}

export interface ReportEvidence {
	evidenceId: string;
	title: string;
	note: string;
	digest: string;
	createdAt: number;
	flowIds: string[];
	artifactHashes: string[];
}

export interface ReportDocument {
	schemaVersion: 1;
	generatedAt: number;
	raw: boolean;
	engagement: { id: string; name: string; scopeRevision: number };
	findings: ReportFinding[];
	evidence: ReportEvidence[];
	validations: ValidationRecord[];
	flows: ReportFlow[];
	artifacts: Array<{ hash: string; size: number; mime: string | null }>;
}

const REPORT_FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;

/** Writes a Markdown or JSON report into the engagement's exports directory. */
export async function generateReport(engagement: Engagement, options: ReportOptions = {}): Promise<ReportResult> {
	const format = options.format ?? "markdown";
	if (format !== "markdown" && format !== "json") {
		throw new HienaError("invalid_arguments", "format must be markdown or json");
	}
	const raw = options.raw ?? false;
	const generatedAt = options.now ?? Date.now();
	const findingIds = normalizeFindingIds(options.findingIds);
	const document = await buildReportDocument(engagement, { raw, findingIds, generatedAt });
	const exportsDir = engagementPaths(engagement.paths, engagement.id).exportsDir;
	ensureDirectory0700(exportsDir);
	const fileName =
		options.out === undefined
			? `report-${generatedAt}.${format === "json" ? "json" : "md"}`
			: validateReportFileName(options.out);
	const file = join(exportsDir, fileName);
	const content = format === "json" ? `${JSON.stringify(document, null, 2)}\n` : renderMarkdownReport(document);
	writePrivateFileAtomic(file, content);
	return {
		fileName,
		file,
		format,
		raw,
		findings: document.findings.length,
		evidence: document.evidence.length,
		flows: document.flows.length,
		artifacts: document.artifacts.length,
		bytes: Buffer.byteLength(content, "utf8"),
	};
}

function normalizeFindingIds(input: string[] | undefined): string[] | undefined {
	if (input === undefined) return undefined;
	if (input.length === 0) return undefined;
	const ids: string[] = [];
	for (const id of input) {
		if (typeof id !== "string" || id === "") {
			throw new HienaError("invalid_arguments", "findingIds must be non-empty strings");
		}
		if (!ids.includes(id)) ids.push(id);
	}
	return ids;
}

function validateReportFileName(name: string): string {
	if (!REPORT_FILE_NAME.test(name) || name.includes("..")) {
		throw new HienaError(
			"invalid_arguments",
			"Report file name must match [A-Za-z0-9][A-Za-z0-9._-]{0,127} without '..'",
		);
	}
	return name;
}

async function buildReportDocument(
	engagement: Engagement,
	options: { raw: boolean; findingIds: string[] | undefined; generatedAt: number },
): Promise<ReportDocument> {
	const store = engagement.store;
	const scope = engagement.currentScope();
	const extraHeaders = scope.policy.redaction.extraHeaders;
	const findings =
		options.findingIds === undefined
			? store.listAllFindings()
			: options.findingIds.map((findingId) => {
					const finding = store.getFinding(findingId);
					if (finding === undefined) throw new HienaError("finding_not_found", `Finding not found: ${findingId}`);
					return finding;
				});
	const validations: ValidationRecord[] = [];
	const validationsByFinding = new Map<string, ValidationRecord>();
	for (const finding of findings) {
		if (finding.validationId === null) continue;
		const validation = store.getValidation(finding.validationId);
		if (validation === undefined) continue;
		validations.push(validation);
		validationsByFinding.set(finding.findingId, validation);
	}
	const allEvidence = store.listAllEvidence();
	const includeEvidenceIds =
		options.findingIds === undefined ? undefined : new Set(findings.flatMap((finding) => finding.evidenceIds));
	const evidence =
		includeEvidenceIds === undefined
			? allEvidence
			: allEvidence.filter((record) => includeEvidenceIds.has(record.evidenceId));
	const flowIds = new Set<string>();
	const artifactHashes = new Set<string>();
	for (const record of evidence) {
		for (const ref of record.refs) {
			if (ref.kind === "flow") flowIds.add(ref.ref);
			else artifactHashes.add(ref.ref);
		}
	}
	for (const validation of validations) {
		flowIds.add(validation.sourceFlowId);
		flowIds.add(validation.replayFlowId);
	}
	const sortedFlowIds = [...flowIds].sort();
	const flows: ReportFlow[] = [];
	for (const flowId of sortedFlowIds) {
		const flow = store.getFlow(flowId);
		if (flow === undefined) continue;
		flows.push(await buildReportFlow(engagement, flow, options.raw, extraHeaders));
	}
	const artifacts: Array<{ hash: string; size: number; mime: string | null }> = [];
	for (const hash of [...artifactHashes].sort()) {
		const artifact = store.getArtifact(hash);
		if (artifact !== undefined) artifacts.push(artifact);
	}
	return {
		schemaVersion: 1,
		generatedAt: options.generatedAt,
		raw: options.raw,
		engagement: { id: engagement.id, name: engagement.name, scopeRevision: scope.revision },
		findings: findings.map((finding) => {
			const validation = validationsByFinding.get(finding.findingId);
			return {
				...presentFinding(finding),
				...(validation === undefined ? {} : { validation }),
			};
		}),
		evidence: evidence.map(evidenceToReport),
		validations,
		flows,
		artifacts,
	};
}

function evidenceToReport(record: EvidenceRecord): ReportEvidence {
	return {
		evidenceId: record.evidenceId,
		title: record.title,
		note: record.note,
		digest: record.digest,
		createdAt: record.createdAt,
		flowIds: record.refs.filter((ref) => ref.kind === "flow").map((ref) => ref.ref),
		artifactHashes: record.refs.filter((ref) => ref.kind === "artifact").map((ref) => ref.ref),
	};
}

async function buildReportFlow(
	engagement: Engagement,
	flow: FlowRecord,
	raw: boolean,
	extraHeaders: readonly string[],
): Promise<ReportFlow> {
	const report: ReportFlow = {
		id: flow.id,
		source: flow.source,
		...(flow.parentFlowId === null ? {} : { parentFlowId: flow.parentFlowId }),
		...(flow.tabId === null ? {} : { tab: flow.tabId }),
		startedAt: flow.startedAt,
		durationMs: flow.durationMs,
		scopeRevision: flow.scopeRevision,
		request: {
			method: flow.request.method,
			url: flow.request.url,
			...(flow.request.httpVersion === null ? {} : { httpVersion: flow.request.httpVersion }),
			headers: raw
				? flow.request.headers.map(([name, value]) => [name, value] as HeaderPair)
				: redactHeaders(flow.request.headers, extraHeaders),
		},
		response: {
			status: flow.response?.status ?? null,
			...(flow.response?.httpVersion == null ? {} : { httpVersion: flow.response.httpVersion }),
			mime: flow.response?.mime ?? null,
			headers: raw
				? (flow.response?.headers ?? []).map(([name, value]) => [name, value] as HeaderPair)
				: redactHeaders(flow.response?.headers ?? [], extraHeaders),
		},
	};
	const requestBody = await buildReportBody(engagement, flow.request.body, null, raw);
	if (requestBody !== undefined) report.request.body = requestBody;
	if (flow.response !== null) {
		const responseBody = await buildReportBody(engagement, flow.response.body, flow.response.mime, raw);
		if (responseBody !== undefined) report.response.body = responseBody;
	}
	if (flow.error !== null) report.error = { code: flow.error.code, message: flow.error.message };
	return report;
}

async function buildReportBody(
	engagement: Engagement,
	body: StoredBody | null,
	mime: string | null,
	raw: boolean,
): Promise<ReportBody | undefined> {
	if (body === null) return undefined;
	if (!raw) {
		const preview = await presentBody(body, mime, engagement.artifacts, LIMITS.bodyPreviewDefault);
		if (preview === undefined) {
			return {
				kind: "unavailable",
				size: body.size ?? 0,
				mime,
				truncated: body.truncated,
				...(body.hash === null ? {} : { artifactHash: body.hash }),
			};
		}
		if (preview.kind === "text") {
			return {
				kind: "text",
				size: preview.size,
				mime,
				encoding: "utf8",
				data: preview.text ?? "",
				truncated: preview.truncated ?? false,
				...(preview.artifactHash === undefined ? {} : { artifactHash: preview.artifactHash }),
			};
		}
		return {
			kind: "binary",
			size: preview.size,
			mime: preview.mime ?? mime,
			truncated: preview.truncated ?? false,
			...(preview.artifactHash === undefined ? {} : { artifactHash: preview.artifactHash }),
		};
	}
	if (body.unavailable || body.hash === null) {
		return { kind: "unavailable", size: body.size ?? 0, mime, truncated: body.truncated };
	}
	const bytes = await engagement.artifacts.read(body.hash);
	if (bytes === null) {
		return { kind: "unavailable", size: body.size ?? 0, mime, truncated: body.truncated, artifactHash: body.hash };
	}
	const text = isTextMime(mime, bytes);
	return {
		kind: text ? "text" : "binary",
		size: body.size ?? bytes.length,
		mime,
		encoding: text ? "utf8" : "base64",
		data: text ? bytes.toString("utf8") : bytes.toString("base64"),
		truncated: body.truncated,
		artifactHash: body.hash,
	};
}

function renderMarkdownReport(document: ReportDocument): string {
	const lines: string[] = [];
	lines.push(`# Hiena engagement report: ${document.engagement.name}`, "");
	lines.push(`- Generated: ${new Date(document.generatedAt).toISOString()}`);
	lines.push(`- Engagement: \`${document.engagement.id}\``);
	lines.push(`- Scope revision: ${document.engagement.scopeRevision}`);
	lines.push(`- Mode: ${document.raw ? "raw (unredacted)" : "redacted"}`);
	lines.push("");

	lines.push(`## Findings (${document.findings.length})`, "");
	if (document.findings.length === 0) lines.push("_No findings._", "");
	for (const finding of document.findings) {
		lines.push(`### ${finding.title}`, "");
		lines.push(`- ID: \`${finding.findingId}\``);
		lines.push(`- Severity: ${finding.severity}`);
		lines.push(`- Status: ${finding.status}`);
		if (finding.category !== undefined) lines.push(`- Category: ${finding.category}`);
		if (finding.cwe !== undefined) lines.push(`- CWE: ${finding.cwe}`);
		if (finding.targetUrl !== undefined) lines.push(`- Target: ${finding.targetUrl}`);
		lines.push(
			`- Evidence: ${finding.evidenceIds.length === 0 ? "none" : finding.evidenceIds.map((id) => `\`${id}\``).join(", ")}`,
		);
		lines.push(
			`- Created: ${new Date(finding.createdAt).toISOString()} (updated ${new Date(finding.updatedAt).toISOString()})`,
		);
		lines.push("", finding.summary, "");
		if (finding.steps.length > 0) {
			lines.push("Steps:", "");
			for (let index = 0; index < finding.steps.length; index++) {
				lines.push(`${index + 1}. ${finding.steps[index] as string}`);
			}
			lines.push("");
		}
		if (finding.validation !== undefined) {
			const validation = finding.validation;
			lines.push(
				`Validation: \`${validation.validationId}\` — ${validation.passed ? "passed" : "failed"} — ${validation.detail}`,
			);
			lines.push(`- Source flow: \`${validation.sourceFlowId}\``);
			lines.push(`- Replay flow: \`${validation.replayFlowId}\``);
			lines.push(`- Check: \`${JSON.stringify(validation.check)}\``);
			lines.push("");
		}
	}

	lines.push(`## Evidence (${document.evidence.length})`, "");
	if (document.evidence.length === 0) lines.push("_No evidence._", "");
	for (const record of document.evidence) {
		lines.push(`### ${record.title}`, "");
		lines.push(`- ID: \`${record.evidenceId}\``);
		lines.push(`- Digest: \`${record.digest}\``);
		lines.push(`- Created: ${new Date(record.createdAt).toISOString()}`);
		lines.push(
			`- Flows: ${record.flowIds.length === 0 ? "none" : record.flowIds.map((id) => `\`${id}\``).join(", ")}`,
		);
		lines.push(
			`- Artifacts: ${record.artifactHashes.length === 0 ? "none" : record.artifactHashes.map((hash) => `\`${hash}\``).join(", ")}`,
		);
		lines.push("", record.note, "");
	}

	lines.push(`## Flows (${document.flows.length})`, "");
	if (document.flows.length === 0) lines.push("_No referenced flows._", "");
	for (const flow of document.flows) {
		lines.push(`### \`${flow.id}\` ${flow.request.method} ${flow.request.url}`, "");
		lines.push(`- Source: ${flow.source}`);
		if (flow.parentFlowId !== undefined) lines.push(`- Parent flow: \`${flow.parentFlowId}\``);
		if (flow.tab !== undefined) lines.push(`- Tab: \`${flow.tab}\``);
		lines.push(`- Started: ${new Date(flow.startedAt).toISOString()} (${flow.durationMs ?? "unknown"} ms)`);
		lines.push(`- Scope revision: ${flow.scopeRevision}`);
		if (flow.error !== undefined) lines.push(`- Error: ${flow.error.code}: ${flow.error.message}`);
		lines.push("", "Request headers:", "", "~~~text");
		for (const [name, value] of flow.request.headers) lines.push(`${name}: ${value}`);
		lines.push("~~~", "");
		if (flow.request.body !== undefined) {
			lines.push("Request body:", "", ...renderBodyLines(flow.request.body), "");
		}
		lines.push(`Response status: ${flow.response.status ?? "none"} (${flow.response.mime ?? "no mime"})`, "");
		lines.push("Response headers:", "", "~~~text");
		for (const [name, value] of flow.response.headers) lines.push(`${name}: ${value}`);
		lines.push("~~~", "");
		if (flow.response.body !== undefined) {
			lines.push("Response body:", "", ...renderBodyLines(flow.response.body), "");
		}
	}

	lines.push(`## Artifacts (${document.artifacts.length})`, "");
	if (document.artifacts.length === 0) lines.push("_No referenced artifacts._", "");
	for (const artifact of document.artifacts) {
		lines.push(`- \`${artifact.hash}\` — ${artifact.size} bytes — ${artifact.mime ?? "unknown mime"}`);
	}
	lines.push("");
	return `${lines.join("\n")}`;
}

function renderBodyLines(body: ReportBody): string[] {
	if (body.kind === "unavailable") {
		return [
			`_Body unavailable (${body.size} bytes${body.artifactHash === undefined ? "" : `, artifact ${body.artifactHash}`})._`,
		];
	}
	if (body.kind === "binary") {
		return [
			`_Binary body: ${body.size} bytes, ${body.mime ?? "unknown mime"}${
				body.artifactHash === undefined ? "" : `, artifact ${body.artifactHash}`
			}.${body.encoding === "base64" && body.data !== undefined ? `\n\nBase64:\n\n~~~text\n${body.data}\n~~~` : ""}_`,
		];
	}
	const text = body.data ?? "";
	const truncatedNote = body.truncated
		? `\n_Truncated${body.artifactHash === undefined ? "" : `; full artifact ${body.artifactHash}`}._`
		: "";
	return ["~~~text", text, "~~~", truncatedNote];
}
