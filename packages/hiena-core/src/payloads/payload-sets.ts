// User-owned fuzz payload sets: validation and stdin input parsing (items are bounded and CR/LF-free).

import { HienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";

const PAYLOAD_SET_NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/;

/** Validates a payload set name. */
export function validatePayloadSetName(name: string): string {
	if (!PAYLOAD_SET_NAME.test(name)) {
		throw new HienaError("invalid_arguments", "Payload set name must match [A-Za-z0-9][A-Za-z0-9_-]{0,63}");
	}
	return name;
}

/** Validates payload items from wire/control input. */
export function validatePayloadItems(value: unknown): string[] {
	if (!Array.isArray(value)) throw new HienaError("invalid_arguments", "Payload items must be an array of strings");
	if (value.length === 0) throw new HienaError("invalid_arguments", "Payload set must contain at least one payload");
	if (value.length > LIMITS.payloadSetItemsMax) {
		throw new HienaError("invalid_arguments", `Payload set exceeds ${LIMITS.payloadSetItemsMax} items`);
	}
	const items: string[] = [];
	for (const entry of value) {
		if (typeof entry !== "string") throw new HienaError("invalid_arguments", "Payload items must be strings");
		if (entry.length === 0) throw new HienaError("invalid_arguments", "Payload items must not be empty");
		if (entry.length > LIMITS.payloadSetItemCharsMax) {
			throw new HienaError("invalid_arguments", `Payload item exceeds ${LIMITS.payloadSetItemCharsMax} characters`);
		}
		if (entry.includes("\r") || entry.includes("\n")) {
			throw new HienaError("invalid_arguments", "Payload items must not contain CR or LF");
		}
		items.push(entry);
	}
	return items;
}

/** Parses stdin input for `hiena payload add`: a JSON array of strings or one payload per non-empty line. */
export function parsePayloadSetInput(text: string): string[] {
	if (Buffer.byteLength(text, "utf8") > LIMITS.payloadSetInputBytesMax) {
		throw new HienaError("invalid_arguments", `Payload input exceeds ${LIMITS.payloadSetInputBytesMax} bytes`);
	}
	const trimmed = text.trim();
	if (trimmed === "") throw new HienaError("invalid_arguments", "Payload set input is empty");
	if (trimmed.startsWith("[")) {
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			throw new HienaError("invalid_arguments", "Payload JSON is invalid");
		}
		return validatePayloadItems(parsed);
	}
	const items: string[] = [];
	for (const rawLine of text.split(/\r?\n/)) {
		const line = rawLine.endsWith("\r") ? rawLine.slice(0, -1) : rawLine;
		if (line === "") continue;
		items.push(line);
	}
	return validatePayloadItems(items);
}
