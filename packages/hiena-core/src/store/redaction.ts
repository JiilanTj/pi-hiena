// Fixed header redaction and tool-argument sanitization for every model-visible path.

import type { HeaderPair } from "./types.ts";

/** Header names whose values are always masked in model-visible output. */
export const SENSITIVE_HEADER_NAMES: readonly string[] = [
	"cookie",
	"set-cookie",
	"authorization",
	"proxy-authorization",
	"x-api-key",
	"x-auth-token",
];

export const REDACTED_VALUE = "<redacted>";

/** Returns true when a header name is in the fixed set or the engagement's extra set. */
export function isSensitiveHeader(name: string, extraHeaders: readonly string[] = []): boolean {
	const lower = name.trim().toLowerCase();
	return SENSITIVE_HEADER_NAMES.includes(lower) || extraHeaders.some((extra) => extra.trim().toLowerCase() === lower);
}

/** Returns headers with sensitive values masked; order and duplicates are preserved. */
export function redactHeaders(headers: readonly HeaderPair[], extraHeaders: readonly string[] = []): HeaderPair[] {
	return headers.map(([name, value]) => [name, isSensitiveHeader(name, extraHeaders) ? REDACTED_VALUE : value]);
}

/** Sanitizes tool call arguments for audit storage (sensitive header values only). */
export function redactToolArgs(value: unknown, extraHeaders: readonly string[] = []): unknown {
	if (Array.isArray(value)) return value.map((item) => redactToolArgs(item, extraHeaders));
	if (value === null || typeof value !== "object") return value;
	const record = value as Record<string, unknown>;
	const result: Record<string, unknown> = {};
	for (const [key, item] of Object.entries(record)) {
		if (key === "headers") {
			if (isHeaderPairs(item)) {
				result[key] = redactHeaders(item, extraHeaders);
				continue;
			}
			if (item !== null && typeof item === "object" && !Array.isArray(item)) {
				const nested = item as Record<string, unknown>;
				if (isHeaderPairs(nested.set)) {
					result[key] = { ...nested, set: redactHeaders(nested.set, extraHeaders) };
					continue;
				}
			}
		}
		result[key] = redactToolArgs(item, extraHeaders);
	}
	return result;
}

function isHeaderPairs(value: unknown): value is HeaderPair[] {
	if (!Array.isArray(value)) return false;
	return value.every(
		(entry) =>
			Array.isArray(entry) && entry.length === 2 && typeof entry[0] === "string" && typeof entry[1] === "string",
	);
}
