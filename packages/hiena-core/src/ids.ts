// Opaque, time-sortable ids: `prefix_` plus a UUIDv7 in lowercase hex.

import { randomBytes } from "node:crypto";

/** Creates a prefixed UUIDv7 id. */
export function newId(prefix: string, nowMillis = Date.now()): string {
	const bytes = randomBytes(16);
	const timestamp = BigInt(nowMillis);
	for (let index = 0; index < 6; index++) {
		bytes[index] = Number((timestamp >> BigInt((5 - index) * 8)) & 0xffn);
	}
	// Version 7 and RFC 4122 variant.
	bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x70;
	bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
	return `${prefix}_${bytes.toString("hex")}`;
}
