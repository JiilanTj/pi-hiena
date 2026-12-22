// Deterministic static endpoint extraction from captured HTML, JavaScript, and JSON response bodies.
// Pure and bounded: no network I/O, no target JavaScript execution, and no HTML/DOM parser dependency.

import { LIMITS } from "../limits.ts";
import { type NormalizedUrl, normalizeHttpUrl } from "../scope/policy.ts";

/** One flow's response body offered to the extractor. */
export interface ReconFlowInput {
	id: string;
	requestUrl: string;
	mime: string | null;
	bytes: Buffer;
	/** True when the caller already cut the body (file larger than the read cap). */
	truncated?: boolean;
}

/** One extracted endpoint candidate. */
export interface ReconCandidate {
	url: string;
	host: string;
	path: string;
	sourceFlows: string[];
	inScope: boolean;
}

export interface ExtractReconOptions {
	candidateLimit: number;
	isInScope: (url: string) => boolean;
}

const MAX_STRING_CHARS = 2048;
const MAX_JSON_NODES = 10_000;
const MAX_JSON_DEPTH = 32;

interface CandidateEntry {
	url: string;
	host: string;
	path: string;
	flows: Set<string>;
}

class Collector {
	readonly entries = new Map<string, CandidateEntry>();
	private readonly scanMax: number;
	private full = false;
	truncated = false;

	constructor(scanMax: number) {
		this.scanMax = scanMax;
	}

	get isFull(): boolean {
		return this.full;
	}

	addRaw(raw: string, baseUrl: string, allowRelative: boolean, flowId: string): void {
		if (this.full) return;
		const trimmed = raw.trim();
		if (trimmed === "" || trimmed.length > MAX_STRING_CHARS) return;
		if (/\s/.test(trimmed)) return;
		const lower = trimmed.toLowerCase();
		const absolute = lower.startsWith("http://") || lower.startsWith("https://");
		const protocolRelative = trimmed.startsWith("//");
		const pathRelative = trimmed.startsWith("/") || trimmed.startsWith("./") || trimmed.startsWith("../");
		if (!absolute && !protocolRelative && !pathRelative) {
			if (!allowRelative) return;
			if (trimmed.startsWith("#") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(trimmed)) return;
		}
		this.resolve(trimmed, baseUrl, flowId);
	}

	addAbsolute(rawUrl: string, baseUrl: string, flowId: string): void {
		if (this.full) return;
		const trimmed = rawUrl.replace(/[.,;:]+$/, "").trim();
		if (!/^https?:\/\//i.test(trimmed)) return;
		this.resolve(trimmed, baseUrl, flowId);
	}

	private resolve(ref: string, baseUrl: string, flowId: string): void {
		let normalized: NormalizedUrl;
		try {
			const resolved = new URL(ref, baseUrl).toString();
			normalized = normalizeHttpUrl(resolved);
		} catch {
			return;
		}
		let entry = this.entries.get(normalized.url);
		if (entry === undefined) {
			if (this.entries.size >= this.scanMax) {
				this.truncated = true;
				this.full = true;
				return;
			}
			entry = {
				url: normalized.url,
				host: normalized.host,
				path: normalized.path,
				flows: new Set(),
			};
			this.entries.set(normalized.url, entry);
		}
		entry.flows.add(flowId);
	}
}

/** Extracts deduplicated, sorted endpoint candidates from stored response bodies. */
export function extractEndpoints(
	flows: readonly ReconFlowInput[],
	options: ExtractReconOptions,
): { candidates: ReconCandidate[]; truncated: boolean } {
	const collector = new Collector(LIMITS.reconCandidatesScanMax);
	let truncated = false;
	let remainingBytes = LIMITS.reconTotalBytesMax;

	for (const flow of flows) {
		if (collector.isFull) {
			truncated = true;
			break;
		}
		if (remainingBytes <= 0) {
			truncated = true;
			break;
		}
		let bytes = flow.bytes;
		if (flow.truncated === true || bytes.length > LIMITS.reconBodyBytesMax) truncated = true;
		if (bytes.length > LIMITS.reconBodyBytesMax) bytes = bytes.subarray(0, LIMITS.reconBodyBytesMax);
		if (bytes.length > remainingBytes) {
			bytes = bytes.subarray(0, remainingBytes);
			truncated = true;
		}
		remainingBytes -= bytes.length;
		const text = bytes.toString("utf8");
		scanFlowText(flow, text, collector);
		if (collector.truncated) truncated = true;
	}

	const sorted = [...collector.entries.values()].sort((a, b) => (a.url < b.url ? -1 : a.url > b.url ? 1 : 0));
	const limited = sorted.slice(0, Math.max(0, options.candidateLimit));
	if (sorted.length > limited.length) truncated = true;
	const candidates: ReconCandidate[] = limited.map((entry) => ({
		url: entry.url,
		host: entry.host,
		path: entry.path,
		sourceFlows: [...entry.flows].sort(),
		inScope: options.isInScope(entry.url),
	}));
	return { candidates, truncated };
}

function scanFlowText(flow: ReconFlowInput, text: string, collector: Collector): void {
	const kind = detectKind(flow.mime, text);
	if (kind === "json") {
		let parsed: unknown;
		let parsedOk = false;
		try {
			parsed = JSON.parse(text);
			parsedOk = true;
		} catch {
			// malformed JSON falls back to text scanning
		}
		if (parsedOk) {
			const budget = { nodes: 0 };
			visitJsonStrings(parsed, 0, budget, (value) => {
				const trimmed = value.trim();
				if (trimmed === "") return;
				if (/https?:\/\//i.test(trimmed)) scanAbsoluteUrls(trimmed, flow.requestUrl, flow.id, collector);
				collector.addRaw(trimmed, flow.requestUrl, false, flow.id);
			});
			return;
		}
		scanQuotedAndBare(text, flow.requestUrl, flow.id, collector);
		return;
	}
	if (kind === "html") {
		scanHtmlAttributes(text, (value) => {
			const decoded = decodeHtmlEntities(decodeJsEscapes(value));
			collector.addRaw(decoded, flow.requestUrl, true, flow.id);
		});
		const scriptPattern = /<script\b[^>]*>([\s\S]*?)<\/script>/gi;
		for (const match of text.matchAll(scriptPattern)) {
			const script = match[1];
			if (script !== undefined && script !== "") scanQuotedAndBare(script, flow.requestUrl, flow.id, collector);
		}
		scanAbsoluteUrls(text, flow.requestUrl, flow.id, collector);
		return;
	}
	scanQuotedAndBare(text, flow.requestUrl, flow.id, collector);
}

function detectKind(mime: string | null, text: string): "html" | "js" | "json" {
	const lower = (mime ?? "").toLowerCase();
	if (lower.includes("json")) return "json";
	if (lower.includes("html") || lower.includes("xhtml")) return "html";
	if (lower.includes("javascript") || lower.includes("ecmascript")) return "js";
	const head = text.trimStart().slice(0, 512);
	if (head.startsWith("{") || head.startsWith("[")) return "json";
	if (head.startsWith("<")) return "html";
	return "js";
}

function scanQuotedAndBare(text: string, baseUrl: string, flowId: string, collector: Collector): void {
	scanQuotedStrings(text, (content) => {
		if (content.includes("${")) return;
		const decoded = decodeJsEscapes(content).trim();
		if (decoded === "") return;
		if (/https?:\/\//i.test(decoded)) scanAbsoluteUrls(decoded, baseUrl, flowId, collector);
		collector.addRaw(decoded, baseUrl, false, flowId);
	});
	scanAbsoluteUrls(text, baseUrl, flowId, collector);
}

function scanHtmlAttributes(text: string, visit: (value: string) => void): void {
	const pattern =
		/\b(?:href|src|action|formaction|poster)\s*=\s*(?:"([^"]{0,2048})"|'([^']{0,2048})'|([^\s"'=<>`]{1,2048}))/gi;
	for (const match of text.matchAll(pattern)) {
		const value = match[1] ?? match[2] ?? match[3];
		if (value !== undefined && value !== "") visit(value);
	}
}

function scanQuotedStrings(text: string, visit: (content: string) => void): void {
	let index = 0;
	while (index < text.length) {
		const ch = text[index];
		if (ch !== '"' && ch !== "'" && ch !== "`") {
			index++;
			continue;
		}
		let cursor = index + 1;
		let content = "";
		let closed = false;
		while (cursor < text.length && content.length <= MAX_STRING_CHARS) {
			const next = text[cursor] as string;
			if (next === "\\") {
				if (cursor + 1 < text.length) {
					content += next + (text[cursor + 1] as string);
					cursor += 2;
					continue;
				}
				cursor++;
				continue;
			}
			if (next === ch) {
				closed = true;
				cursor++;
				break;
			}
			if (next === "\n" || next === "\r") break;
			content += next;
			cursor++;
		}
		if (closed && content !== "" && content.length <= MAX_STRING_CHARS) {
			if (!(ch === "`" && content.includes("${"))) visit(content);
		}
		index = closed ? cursor : index + 1;
	}
}

function scanAbsoluteUrls(text: string, baseUrl: string, flowId: string, collector: Collector): void {
	const pattern = /https?:\/\/[^\s"'<>`\\]+/gi;
	for (const match of text.matchAll(pattern)) {
		collector.addAbsolute(match[0], baseUrl, flowId);
	}
}

function visitJsonStrings(
	value: unknown,
	depth: number,
	budget: { nodes: number },
	visit: (value: string) => void,
): void {
	if (budget.nodes >= MAX_JSON_NODES || depth > MAX_JSON_DEPTH) return;
	budget.nodes += 1;
	if (typeof value === "string") {
		visit(value);
		return;
	}
	if (Array.isArray(value)) {
		for (const item of value) {
			if (budget.nodes >= MAX_JSON_NODES) return;
			visitJsonStrings(item, depth + 1, budget, visit);
		}
		return;
	}
	if (typeof value === "object" && value !== null) {
		for (const entry of Object.values(value as Record<string, unknown>)) {
			if (budget.nodes >= MAX_JSON_NODES) return;
			visitJsonStrings(entry, depth + 1, budget, visit);
		}
	}
}

function decodeJsEscapes(input: string): string {
	if (!input.includes("\\")) return input;
	let result = "";
	let index = 0;
	while (index < input.length && result.length <= MAX_STRING_CHARS * 2) {
		const ch = input[index] as string;
		if (ch !== "\\") {
			result += ch;
			index++;
			continue;
		}
		const next = input[index + 1];
		if (next === undefined) break;
		if (next === "/") {
			result += "/";
			index += 2;
		} else if (next === "\\" || next === '"' || next === "'" || next === "`") {
			result += next;
			index += 2;
		} else if (next === "u") {
			const hex = input.slice(index + 2, index + 6);
			if (/^[0-9a-fA-F]{4}$/.test(hex)) {
				result += String.fromCharCode(Number.parseInt(hex, 16));
				index += 6;
			} else {
				result += next;
				index += 2;
			}
		} else if (next === "x") {
			const hex = input.slice(index + 2, index + 4);
			if (/^[0-9a-fA-F]{2}$/.test(hex)) {
				result += String.fromCharCode(Number.parseInt(hex, 16));
				index += 4;
			} else {
				result += next;
				index += 2;
			}
		} else if (next === "n") {
			result += "\n";
			index += 2;
		} else if (next === "r") {
			result += "\r";
			index += 2;
		} else if (next === "t") {
			result += "\t";
			index += 2;
		} else {
			result += next;
			index += 2;
		}
	}
	return result;
}

const HTML_ENTITIES: Readonly<Record<string, string>> = {
	amp: "&",
	lt: "<",
	gt: ">",
	quot: '"',
	apos: "'",
};

function decodeHtmlEntities(input: string): string {
	if (!input.includes("&")) return input;
	return input.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|amp|lt|gt|quot|apos);/g, (match, body: string) => {
		if (body.startsWith("#x") || body.startsWith("#X")) {
			const code = Number.parseInt(body.slice(2), 16);
			if (Number.isInteger(code) && code > 0 && code <= 0x10ffff) return String.fromCodePoint(code);
			return match;
		}
		if (body.startsWith("#")) {
			const code = Number.parseInt(body.slice(1), 10);
			if (Number.isInteger(code) && code > 0 && code <= 0x10ffff) return String.fromCodePoint(code);
			return match;
		}
		return HTML_ENTITIES[body] ?? match;
	});
}
