// User-side scope onboarding helpers: parse simple scope specs and extract target candidates from pasted text.

import { isIP } from "node:net";
import { HienaError } from "../errors.ts";
import { classifyIpAddress } from "./network.ts";
import { normalizeHttpUrl, type ScopeRule } from "./policy.ts";

export interface ParsedScopeSpecs {
	rules: ScopeRule[];
	hasPrivateHost: boolean;
}

/** Returns true for localhost and literal loopback/private/reserved addresses (no DNS). */
export function isPrivateHost(host: string): boolean {
	const lower = host.toLowerCase();
	if (lower === "localhost" || lower.endsWith(".localhost")) return true;
	const bare = lower.startsWith("[") && lower.endsWith("]") ? lower.slice(1, -1) : lower;
	return isIP(bare) !== 0 && classifyIpAddress(bare) !== null;
}

/** Parses simple allow specs: host, *.host, or an http(s) URL into scope allow rules. */
export function parseScopeSpecs(specs: string[]): ParsedScopeSpecs {
	const rules: ScopeRule[] = [];
	let hasPrivateHost = false;
	for (const raw of specs) {
		const spec = raw.trim();
		if (spec === "") continue;
		if (/^https?:\/\//i.test(spec)) {
			const url = normalizeHttpUrl(spec);
			const rule: ScopeRule = { effect: "allow", hosts: [url.host], schemes: [url.scheme] };
			const defaultPort = url.scheme === "https" ? 443 : 80;
			if (url.port !== defaultPort) rule.ports = [url.port];
			if (url.pathname !== "/") rule.paths = [url.pathname];
			rules.push(rule);
			if (isPrivateHost(url.host)) hasPrivateHost = true;
			continue;
		}
		if (
			spec.length > 253 ||
			!/^(?:\*\.)?[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(spec) ||
			spec.includes("..")
		) {
			throw new HienaError(
				"invalid_arguments",
				`Invalid scope target "${raw}" (use host, *.host, or https://host[:port]/path)`,
			);
		}
		const host = spec.toLowerCase();
		rules.push({ effect: "allow", hosts: [host] });
		if (isPrivateHost(host)) hasPrivateHost = true;
	}
	if (rules.length === 0) throw new HienaError("invalid_arguments", "No scope targets provided");
	return { rules, hasPrivateHost };
}

/** Splits pasted/typed scope input on whitespace, commas, or newlines. */
export function splitScopeInput(text: string): string[] {
	return text
		.split(/[\s,]+/)
		.map((entry) => entry.trim())
		.filter((entry) => entry !== "");
}

const MAX_EXTRACTED_TARGETS = 50;

/**
 * Deterministically extracts URL, wildcard host, IP, and domain candidates from pasted bounty text.
 * Emails and hosts inside URLs are skipped; the user reviews/edits candidates before any scope commit.
 */
export function extractScopeTargetsFromText(text: string): string[] {
	const targets: string[] = [];
	const seen = new Set<string>();
	const add = (raw: string) => {
		let value = raw.trim().replace(/[.,;:!?]+$/, "");
		if (value === "") return;
		if (/^https?:\/\//i.test(value) || value.startsWith("*.")) {
			// keep URL / wildcard form
		} else {
			value = value.toLowerCase();
		}
		if (value.length > 2048) return;
		const key = value.toLowerCase();
		if (seen.has(key)) return;
		seen.add(key);
		targets.push(value);
	};
	const consider = (raw: string) => {
		if (targets.length >= MAX_EXTRACTED_TARGETS) return;
		const value = raw.trim().replace(/[.,;:!?]+$/, "");
		if (value === "") return;
		try {
			if (/^https?:\/\//i.test(value)) {
				normalizeHttpUrl(value);
				add(value);
				return;
			}
			if (value.startsWith("*.")) {
				parseScopeSpecs([value]);
				add(value.toLowerCase());
				return;
			}
			if (isIP(value) !== 0) {
				add(value);
				return;
			}
			parseScopeSpecs([value]);
			add(value.toLowerCase());
		} catch {
			// ignore tokens that are not valid scope specs
		}
	};

	const urlPattern = /https?:\/\/[^\s<>"'`)\]}]+/gi;
	for (const match of text.matchAll(urlPattern)) consider(match[0]);

	const wildcardPattern =
		/(?<![A-Za-z0-9@./-])\*\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+/g;
	for (const match of text.matchAll(wildcardPattern)) consider(match[0]);

	const ipPattern = /(?<![A-Za-z0-9@./-])(?:\d{1,3}\.){3}\d{1,3}(?![A-Za-z0-9./-])/g;
	for (const match of text.matchAll(ipPattern)) consider(match[0]);

	const domainPattern =
		/(?<![A-Za-z0-9@./-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}(?![A-Za-z0-9./-])/g;
	for (const match of text.matchAll(domainPattern)) consider(match[0]);

	return targets;
}
