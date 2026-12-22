// Combined scope check: policy rules, DNS resolution, and resolved-address policy.

import { isIP } from "node:net";
import { classifyIpAddress, resolveHostAddresses } from "./network.ts";
import { evaluatePolicy, type NormalizedUrl, normalizeHttpUrl, type ScopePolicy } from "./policy.ts";

/** Resolves a host to addresses; injected in tests. */
export type ResolveHost = (host: string) => Promise<string[]>;

/** All denial reasons the service can return for an active action. */
export type ScopeDenyReason =
	| "not_in_scope"
	| "method_not_allowed"
	| "port_not_allowed"
	| "scheme_not_allowed"
	| "private_address"
	| "redirect_blocked";

/** Result of checking one active request target. */
export type ScopeCheck =
	| { kind: "allowed"; url: NormalizedUrl; addresses: string[] }
	| { kind: "denied"; reason: ScopeDenyReason; message: string; url: string; ruleId?: string }
	| { kind: "dns_failure"; url: NormalizedUrl; message: string };

/** Result of a synchronous scope-rule check (no DNS lookup). */
export type PolicyOnlyCheck =
	| { kind: "allowed"; url: NormalizedUrl }
	| { kind: "denied"; reason: ScopeDenyReason; message: string; url: string; ruleId?: string };

/**
 * Evaluates policy rules plus literal private-address blocking without resolving DNS.
 * Used for candidate marking/preflight; active actions still run the full `checkScopeUrl`.
 */
export function checkScopePolicyOnly(
	policy: ScopePolicy,
	rawUrl: string,
	method: string,
	options: { blockedAsRedirect?: boolean } = {},
): PolicyOnlyCheck {
	const url = normalizeHttpUrl(rawUrl);
	const evaluation = evaluatePolicy(policy, {
		scheme: url.scheme,
		host: url.host,
		port: url.port,
		pathname: url.pathname,
		method: method.trim().toUpperCase(),
	});
	if (evaluation.kind === "denied") {
		const reason = options.blockedAsRedirect ? "redirect_blocked" : evaluation.reason;
		return {
			kind: "denied",
			reason,
			message: evaluation.message,
			url: url.url,
			...(evaluation.ruleId === undefined ? {} : { ruleId: evaluation.ruleId }),
		};
	}
	const bareHost = url.host.startsWith("[") && url.host.endsWith("]") ? url.host.slice(1, -1) : url.host;
	if (!policy.network.allowPrivateAddresses && isIP(bareHost) !== 0) {
		const category = classifyIpAddress(bareHost);
		if (category !== null) {
			return {
				kind: "denied",
				reason: "private_address",
				message: `Address ${bareHost} is blocked (${category}) by scope network policy`,
				url: url.url,
			};
		}
	}
	return { kind: "allowed", url };
}

/** Evaluates an active request against current policy, resolving DNS and checking addresses. */
export async function checkScopeUrl(
	policy: ScopePolicy,
	rawUrl: string,
	method: string,
	options: { resolveHost?: ResolveHost; blockedAsRedirect?: boolean } = {},
): Promise<ScopeCheck> {
	const url = normalizeHttpUrl(rawUrl);
	const methodUpper = method.trim().toUpperCase();
	const evaluation = evaluatePolicy(policy, {
		scheme: url.scheme,
		host: url.host,
		port: url.port,
		pathname: url.pathname,
		method: methodUpper,
	});
	if (evaluation.kind === "denied") {
		const reason = options.blockedAsRedirect ? "redirect_blocked" : evaluation.reason;
		return {
			kind: "denied",
			reason,
			message: evaluation.message,
			url: url.url,
			...(evaluation.ruleId === undefined ? {} : { ruleId: evaluation.ruleId }),
		};
	}
	let addresses: string[];
	try {
		addresses = await (options.resolveHost ?? resolveHostAddresses)(url.host);
		if (addresses.length === 0) {
			return { kind: "dns_failure", url, message: `DNS resolution returned no addresses for ${url.host}` };
		}
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { kind: "dns_failure", url, message: `DNS resolution failed for ${url.host}: ${message}` };
	}
	if (!policy.network.allowPrivateAddresses) {
		for (const address of addresses) {
			const category = classifyIpAddress(address);
			if (category !== null) {
				return {
					kind: "denied",
					reason: "private_address",
					message: `Address ${address} is blocked (${category}) by scope network policy`,
					url: url.url,
				};
			}
		}
	}
	return { kind: "allowed", url, addresses };
}
