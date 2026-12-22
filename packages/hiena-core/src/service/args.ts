// Tool argument validation helpers: strict shapes at the tool trust boundary.

import { HienaError } from "../errors.ts";

/** Returns the args record after rejecting non-objects and unknown keys. */
export function expectArgs(value: unknown, allowed: readonly string[], tool: string): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new HienaError("invalid_arguments", `${tool} arguments must be an object`);
	}
	const record = value as Record<string, unknown>;
	for (const key of Object.keys(record)) {
		if (!allowed.includes(key)) throw new HienaError("invalid_arguments", `Unknown argument for ${tool}: ${key}`);
	}
	return record;
}

/** Requires a string argument. */
export function requireString(record: Record<string, unknown>, key: string, label = key): string {
	const value = record[key];
	if (typeof value !== "string") throw new HienaError("invalid_arguments", `${label} must be a string`);
	return value;
}

/** Returns an optional string argument, rejecting other types. */
export function optionalString(record: Record<string, unknown>, key: string, label = key): string | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "string") throw new HienaError("invalid_arguments", `${label} must be a string`);
	return value;
}

/** Returns an optional finite number argument, rejecting other types. */
export function optionalNumber(record: Record<string, unknown>, key: string, label = key): number | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (typeof value !== "number" || !Number.isFinite(value)) {
		throw new HienaError("invalid_arguments", `${label} must be a finite number`);
	}
	return value;
}

/** Returns an optional array of strings. */
export function optionalStringArray(record: Record<string, unknown>, key: string, label = key): string[] | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
		throw new HienaError("invalid_arguments", `${label} must be an array of strings`);
	}
	return value as string[];
}

/** Returns a required array of strings. */
export function requireStringArray(record: Record<string, unknown>, key: string, label = key): string[] {
	const value = optionalStringArray(record, key, label);
	if (value === undefined) throw new HienaError("invalid_arguments", `${label} must be an array of strings`);
	return value;
}

/** Validates a value is one of the allowed string literals. */
export function requireEnum<T extends string>(value: unknown, allowed: readonly T[], label: string): T {
	if (typeof value !== "string" || !(allowed as readonly string[]).includes(value)) {
		throw new HienaError("invalid_arguments", `${label} must be one of: ${allowed.join(", ")}`);
	}
	return value as T;
}

/** Validates an ordered list of HTTP header pairs. */
export function headerPairs(value: unknown, label: string): Array<[string, string]> {
	if (!Array.isArray(value))
		throw new HienaError("invalid_arguments", `${label} must be an array of [name, value] pairs`);
	const pairs: Array<[string, string]> = [];
	for (const entry of value) {
		if (
			!Array.isArray(entry) ||
			entry.length !== 2 ||
			typeof entry[0] !== "string" ||
			typeof entry[1] !== "string" ||
			entry[0].trim() === ""
		) {
			throw new HienaError("invalid_arguments", `${label} entries must be [name, value] string pairs`);
		}
		pairs.push([entry[0], entry[1]]);
	}
	return pairs;
}

/** Validates a record with a fixed key set. */
export function expectRecord(value: unknown, label: string, allowed?: readonly string[]): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new HienaError("invalid_arguments", `${label} must be an object`);
	}
	const record = value as Record<string, unknown>;
	if (allowed !== undefined) {
		for (const key of Object.keys(record)) {
			if (!allowed.includes(key)) throw new HienaError("invalid_arguments", `Unknown field in ${label}: ${key}`);
		}
	}
	return record;
}

/** Validates an optional record argument. */
export function optionalRecord(
	record: Record<string, unknown>,
	key: string,
	label: string,
	allowed?: readonly string[],
): Record<string, unknown> | undefined {
	const value = record[key];
	if (value === undefined) return undefined;
	return expectRecord(value, label, allowed);
}
