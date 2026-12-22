// IP address classification (private/public) and DNS resolution for scope checks.

import { promises as dns } from "node:dns";
import { isIP } from "node:net";

/** Returns a category name when an address is not publicly routable, else null. */
export function classifyIpAddress(address: string): string | null {
	let bare = address.trim();
	if (bare.startsWith("[") && bare.endsWith("]")) bare = bare.slice(1, -1);
	const zone = bare.indexOf("%");
	if (zone !== -1) bare = bare.slice(0, zone);
	const family = isIP(bare);
	if (family === 4) return classifyIpv4(parseIpv4(bare));
	if (family === 6) {
		const value = parseIpv6(bare);
		if (value === null) return "reserved";
		return classifyIpv6(value);
	}
	return "unparseable";
}

function parseIpv4(address: string): number {
	const parts = address.split(".").map(Number);
	return (((parts[0] ?? 0) << 24) | ((parts[1] ?? 0) << 16) | ((parts[2] ?? 0) << 8) | (parts[3] ?? 0)) >>> 0;
}

function classifyIpv4(value: number): string | null {
	const first = (value >>> 24) & 0xff;
	const second = (value >>> 16) & 0xff;
	const third = (value >>> 8) & 0xff;
	if (value === 0) return "unspecified";
	if (first === 10) return "private";
	if (first === 100 && second >= 64 && second <= 127) return "cgnat";
	if (first === 127) return "loopback";
	if (first === 169 && second === 254) return "link_local";
	if (first === 172 && second >= 16 && second <= 31) return "private";
	if (first === 192 && second === 168) return "private";
	if (first === 192 && second === 0 && third === 0) return "reserved";
	if (first >= 224 && first <= 239) return "multicast";
	if (first >= 240) return "reserved";
	return null;
}

function parseIpv6(address: string): bigint | null {
	const lower = address.toLowerCase();
	const doubleColon = lower.indexOf("::");
	if (lower.indexOf("::", doubleColon + 1) !== -1) return null;
	const parseGroups = (part: string): number[] | null => {
		if (part === "") return [];
		const groups: number[] = [];
		const pieces = part.split(":");
		for (let index = 0; index < pieces.length; index++) {
			const piece = pieces[index] ?? "";
			if (piece.includes(".")) {
				if (index !== pieces.length - 1 || isIP(piece) !== 4) return null;
				const value = parseIpv4(piece);
				groups.push((value >>> 16) & 0xffff, value & 0xffff);
				continue;
			}
			if (!/^[0-9a-f]{1,4}$/.test(piece)) return null;
			groups.push(Number.parseInt(piece, 16));
		}
		return groups;
	};
	let groups: number[];
	if (doubleColon === -1) {
		const parsed = parseGroups(lower);
		if (parsed === null || parsed.length !== 8) return null;
		groups = parsed;
	} else {
		const left = parseGroups(lower.slice(0, doubleColon));
		const right = parseGroups(lower.slice(doubleColon + 2));
		if (left === null || right === null) return null;
		const missing = 8 - left.length - right.length;
		if (missing < 1) return null;
		groups = [...left, ...new Array<number>(missing).fill(0), ...right];
	}
	let value = 0n;
	for (const group of groups) value = (value << 16n) | BigInt(group);
	return value;
}

function classifyIpv6(value: bigint): string | null {
	// IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96, excluding :: and ::1) borrow IPv4 rules.
	const high96 = value >> 32n;
	if (high96 === 0xffffn || (high96 === 0n && value > 1n)) {
		return classifyIpv4(Number(value & 0xffffffffn));
	}
	if (value === 0n) return "unspecified";
	if (value === 1n) return "loopback";
	if ((value & 0xfe00_0000_0000_0000_0000_0000_0000_0000n) === 0xfc00_0000_0000_0000_0000_0000_0000_0000n)
		return "unique_local";
	if ((value & 0xffc0_0000_0000_0000_0000_0000_0000_0000n) === 0xfe80_0000_0000_0000_0000_0000_0000_0000n)
		return "link_local";
	if ((value & 0xff00_0000_0000_0000_0000_0000_0000_0000n) === 0xff00_0000_0000_0000_0000_0000_0000_0000n)
		return "multicast";
	return null;
}

/** Resolves a hostname (or returns an IP literal) to all addresses. */
export async function resolveHostAddresses(host: string): Promise<string[]> {
	let bare = host;
	if (bare.startsWith("[") && bare.endsWith("]")) bare = bare.slice(1, -1);
	if (isIP(bare) !== 0) return [bare];
	const records = await dns.lookup(bare, { all: true, verbatim: true });
	return records.map((record) => record.address);
}
