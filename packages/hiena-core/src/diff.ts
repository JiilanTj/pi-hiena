// Deterministic flow comparison: status, header changes, and bounded body diff.

import { artifactHash } from "./store/artifacts.ts";
import type { FlowRecord, HeaderPair, JsonValue } from "./store/types.ts";

/** Model-facing diff output matching the `flow_diff` tool contract. */
export interface FlowDiff {
	a: string;
	b: string;
	status: { a: number | null; b: number | null; changed: boolean };
	headers: { added: string[]; removed: string[]; changed: Array<{ name: string; redacted: boolean }> };
	body: {
		kind: "text" | "json" | "binary" | "empty" | "missing";
		changed: boolean;
		summary: string;
		diffPreview?: string;
		truncated?: boolean;
	};
}

export interface DiffFlowInput {
	id: string;
	status: number | null;
	headers: HeaderPair[];
	body: Buffer | null;
	bodyUnavailable: boolean;
	mime: string | null;
}

export interface DiffOptions {
	isSensitiveHeader: (name: string) => boolean;
	previewLimit: number;
}

const TEXT_MIME_HINTS = [
	"application/json",
	"application/javascript",
	"application/xml",
	"application/x-www-form-urlencoded",
	"application/graphql",
	"image/svg+xml",
];

/** Builds diff input from a stored flow and its decoded response body bytes. */
export function diffInputFromFlow(
	flow: FlowRecord,
	responseBody: Buffer | null,
	bodyUnavailable: boolean,
): DiffFlowInput {
	return {
		id: flow.id,
		status: flow.response?.status ?? null,
		headers: flow.response?.headers ?? [],
		body: responseBody,
		bodyUnavailable: bodyUnavailable || (flow.response?.body?.unavailable ?? false),
		mime: flow.response?.mime ?? null,
	};
}

/** Computes the deterministic diff between two flows. */
export function diffFlows(a: DiffFlowInput, b: DiffFlowInput, options: DiffOptions): FlowDiff {
	const headerDiff = diffHeaders(a.headers, b.headers, options.isSensitiveHeader);
	const body = diffBodies(a, b, options.previewLimit);
	return {
		a: a.id,
		b: b.id,
		status: { a: a.status, b: b.status, changed: a.status !== b.status },
		headers: headerDiff,
		body,
	};
}

function diffHeaders(
	a: HeaderPair[],
	b: HeaderPair[],
	isSensitiveHeader: (name: string) => boolean,
): FlowDiff["headers"] {
	const aMap = groupHeaders(a);
	const bMap = groupHeaders(b);
	const added: string[] = [];
	const removed: string[] = [];
	const changed: Array<{ name: string; redacted: boolean }> = [];
	const allNames = new Set([...aMap.keys(), ...bMap.keys()]);
	for (const name of [...allNames].sort()) {
		const aValues = aMap.get(name);
		const bValues = bMap.get(name);
		if (aValues === undefined) {
			added.push(name);
		} else if (bValues === undefined) {
			removed.push(name);
		} else if (!arraysEqual(aValues, bValues)) {
			changed.push({ name, redacted: isSensitiveHeader(name) });
		}
	}
	return { added, removed, changed };
}

function groupHeaders(headers: HeaderPair[]): Map<string, string[]> {
	const map = new Map<string, string[]>();
	for (const [name, value] of headers) {
		const key = name.toLowerCase();
		const list = map.get(key);
		if (list === undefined) map.set(key, [value]);
		else list.push(value);
	}
	return map;
}

function arraysEqual(a: string[], b: string[]): boolean {
	if (a.length !== b.length) return false;
	for (let index = 0; index < a.length; index++) {
		if (a[index] !== b[index]) return false;
	}
	return true;
}

function isTextLike(mime: string | null, bytes: Buffer): boolean {
	if (mime !== null) {
		const lower = mime.toLowerCase();
		if (lower.startsWith("text/") || TEXT_MIME_HINTS.some((hint) => lower.includes(hint))) return true;
		if (
			lower.startsWith("image/") ||
			lower.startsWith("audio/") ||
			lower.startsWith("video/") ||
			lower.startsWith("font/") ||
			lower === "application/octet-stream" ||
			lower === "application/pdf" ||
			lower === "application/zip"
		) {
			return false;
		}
	}
	for (const byte of bytes.subarray(0, Math.min(bytes.length, 1024))) {
		if (byte === 0) return false;
	}
	return true;
}

function diffBodies(a: DiffFlowInput, b: DiffFlowInput, previewLimit: number): FlowDiff["body"] {
	const aMissing = a.body === null || a.bodyUnavailable;
	const bMissing = b.body === null || b.bodyUnavailable;
	if (aMissing || bMissing) {
		if (aMissing && bMissing)
			return { kind: "missing", changed: false, summary: "response body missing on both sides" };
		return { kind: "missing", changed: true, summary: "response body missing on one side" };
	}
	const aBytes = a.body as Buffer;
	const bBytes = b.body as Buffer;
	const aEmpty = aBytes.length === 0;
	const bEmpty = bBytes.length === 0;
	if (aEmpty && bEmpty) return { kind: "empty", changed: false, summary: "both bodies empty" };
	const textLike = (a.body !== null && isTextLike(a.mime, aBytes)) || (b.body !== null && isTextLike(b.mime, bBytes));
	if (!textLike) {
		const aHash = artifactHash(aBytes);
		const bHash = artifactHash(bBytes);
		const changed = aHash !== bHash;
		return {
			kind: "binary",
			changed,
			summary: changed
				? `binary bodies differ (${aBytes.length} bytes vs ${bBytes.length} bytes)`
				: "binary bodies identical",
		};
	}
	const aText = aBytes.toString("utf8");
	const bText = bBytes.toString("utf8");
	const jsonA = parseJsonIfPossible(aText, a.mime);
	const jsonB = parseJsonIfPossible(bText, b.mime);
	if (jsonA.ok && jsonB.ok) {
		return diffJson(jsonA.value, jsonB.value, previewLimit);
	}
	if (aText === bText) return { kind: "text", changed: false, summary: "text bodies identical" };
	const diff = textDiff(aText, bText, previewLimit);
	return {
		kind: "text",
		changed: true,
		summary: `text bodies differ (${aText.length} chars vs ${bText.length} chars)`,
		...(diff.preview !== "" ? { diffPreview: diff.preview } : {}),
		...(diff.truncated ? { truncated: true } : {}),
	};
}

function parseJsonIfPossible(text: string, mime: string | null): { ok: true; value: JsonValue } | { ok: false } {
	const looksJson = (mime ?? "").toLowerCase().includes("json") || /^\s*[[{]/.test(text);
	if (!looksJson || text.trim() === "") return { ok: false };
	try {
		return { ok: true, value: JSON.parse(text) as JsonValue };
	} catch {
		return { ok: false };
	}
}

function diffJson(a: JsonValue, b: JsonValue, previewLimit: number): FlowDiff["body"] {
	const changes: string[] = [];
	collectJsonChanges(a, b, "", changes, 200);
	if (changes.length === 0) return { kind: "json", changed: false, summary: "JSON bodies equal" };
	const preview = changes.join("\n");
	const truncated = preview.length > previewLimit;
	const diffPreview = truncated ? preview.slice(0, previewLimit) : preview;
	return {
		kind: "json",
		changed: true,
		summary: `JSON differs at ${changes.length}${changes.length >= 200 ? "+" : ""} pointer(s)`,
		diffPreview,
		...(truncated ? { truncated: true } : {}),
	};
}

function collectJsonChanges(a: JsonValue, b: JsonValue, pointer: string, out: string[], max: number): void {
	if (out.length >= max) return;
	if (a === b) return;
	const aObj = a !== null && typeof a === "object";
	const bObj = b !== null && typeof b === "object";
	if (!aObj || !bObj) {
		out.push(`${pointer === "" ? "/" : pointer}: ${shortJson(a)} -> ${shortJson(b)}`);
		return;
	}
	if (Array.isArray(a) !== Array.isArray(b)) {
		out.push(`${pointer === "" ? "/" : pointer}: ${shortJson(a)} -> ${shortJson(b)}`);
		return;
	}
	if (Array.isArray(a) && Array.isArray(b)) {
		const length = Math.max(a.length, b.length);
		for (let index = 0; index < length; index++) {
			const next = `${pointer}/${index}`;
			if (index >= a.length) out.push(`${next}: (missing) -> ${shortJson(b[index] ?? null)}`);
			else if (index >= b.length) out.push(`${next}: ${shortJson(a[index] ?? null)} -> (missing)`);
			else collectJsonChanges(a[index] ?? null, b[index] ?? null, next, out, max);
			if (out.length >= max) return;
		}
		return;
	}
	const aRecord = a as Record<string, JsonValue>;
	const bRecord = b as Record<string, JsonValue>;
	const keys = [...new Set([...Object.keys(aRecord), ...Object.keys(bRecord)])].sort();
	for (const key of keys) {
		const escaped = key.replace(/~/g, "~0").replace(/\//g, "~1");
		const next = `${pointer}/${escaped}`;
		const inA = Object.hasOwn(aRecord, key);
		const inB = Object.hasOwn(bRecord, key);
		if (!inA) out.push(`${next}: (missing) -> ${shortJson(bRecord[key] ?? null)}`);
		else if (!inB) out.push(`${next}: ${shortJson(aRecord[key] ?? null)} -> (missing)`);
		else collectJsonChanges(aRecord[key] ?? null, bRecord[key] ?? null, next, out, max);
		if (out.length >= max) return;
	}
}

function shortJson(value: JsonValue): string {
	const text = JSON.stringify(value) ?? "null";
	return text.length > 120 ? `${text.slice(0, 117)}...` : text;
}

function textDiff(a: string, b: string, previewLimit: number): { preview: string; truncated: boolean } {
	const aLines = a.split("\n");
	const bLines = b.split("\n");
	const MAX_LINES = 300;
	if (aLines.length > MAX_LINES || bLines.length > MAX_LINES) {
		return {
			preview: `(too many lines to diff: ${aLines.length} vs ${bLines.length})`,
			truncated: true,
		};
	}
	let prefix = 0;
	while (prefix < aLines.length && prefix < bLines.length && aLines[prefix] === bLines[prefix]) prefix++;
	let suffix = 0;
	while (
		suffix < aLines.length - prefix &&
		suffix < bLines.length - prefix &&
		aLines[aLines.length - 1 - suffix] === bLines[bLines.length - 1 - suffix]
	) {
		suffix++;
	}
	const aMid = aLines.slice(prefix, aLines.length - suffix);
	const bMid = bLines.slice(prefix, bLines.length - suffix);
	const lcs = lcsTable(aMid, bMid);
	const out: string[] = [`@@ -${prefix + 1},${aMid.length} +${prefix + 1},${bMid.length} @@`];
	let i = 0;
	let j = 0;
	while (i < aMid.length && j < bMid.length) {
		if (aMid[i] === bMid[j]) {
			out.push(` ${aMid[i]}`);
			i++;
			j++;
		} else if ((lcs[i + 1]?.[j] ?? 0) >= (lcs[i]?.[j + 1] ?? 0)) {
			out.push(`-${aMid[i]}`);
			i++;
		} else {
			out.push(`+${bMid[j]}`);
			j++;
		}
	}
	while (i < aMid.length) {
		out.push(`-${aMid[i]}`);
		i++;
	}
	while (j < bMid.length) {
		out.push(`+${bMid[j]}`);
		j++;
	}
	const full = out.join("\n");
	const truncated = full.length > previewLimit;
	return { preview: truncated ? full.slice(0, previewLimit) : full, truncated };
}

function lcsTable(a: string[], b: string[]): number[][] {
	const table: number[][] = Array.from({ length: a.length + 1 }, () => new Array<number>(b.length + 1).fill(0));
	for (let i = a.length - 1; i >= 0; i--) {
		for (let j = b.length - 1; j >= 0; j--) {
			const row = table[i] as number[];
			const nextRow = table[i + 1] as number[];
			row[j] = a[i] === b[j] ? (nextRow[j + 1] ?? 0) + 1 : Math.max(nextRow[j] ?? 0, row[j + 1] ?? 0);
		}
	}
	return table;
}
