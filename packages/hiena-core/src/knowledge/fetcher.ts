// Bounded public-only HTTP fetcher for allowlisted knowledge sources (no target scope needed).

import { HienaError } from "../errors.ts";
import { type HopCheck, sendGuardedRequest } from "../http/client.ts";
import type { ResolveHost, ScopeCheck } from "../scope/check.ts";
import { classifyIpAddress, resolveHostAddresses } from "../scope/network.ts";
import { type NormalizedUrl, normalizeHttpUrl } from "../scope/policy.ts";
import type { HeaderPair } from "../store/types.ts";

export interface KnowledgeFetchRequest {
	url: string;
	method: "GET" | "POST";
	headers?: HeaderPair[];
	body?: Buffer | null;
	timeoutMs: number;
	maxBytes: number;
	signal?: AbortSignal;
}

export interface KnowledgeFetchResponse {
	status: number;
	body: Buffer;
	truncated: boolean;
	mime: string | null;
}

/** Injectable transport for live knowledge lookups; tests replace this with canned responses. */
export type KnowledgeFetcher = (request: KnowledgeFetchRequest) => Promise<KnowledgeFetchResponse>;

export interface KnowledgeFetcherOptions {
	resolveHost?: ResolveHost;
}

const CVE_PATH = /^\/api\/cve\/CVE-\d{4}-\d{4,}$/;
const DEFINITION_PATH = /^\/data\/definitions\/\d{1,5}\.html$/;
const OSV_VULN_PATH = /^\/v1\/vulns\/[A-Za-z0-9._-]{1,128}$/;

/**
 * Fixed allowlist of public knowledge endpoints. knowledge_grabber never accepts a caller-supplied URL;
 * only these HTTPS hosts/paths can be fetched, and private/DNS-failure checks still apply.
 */
export function isAllowedKnowledgeRequest(url: NormalizedUrl, method: string): boolean {
	if (url.scheme !== "https") return false;
	const upper = method.toUpperCase();
	const host = url.host.toLowerCase();
	if (host === "cveawg.mitre.org") return upper === "GET" && CVE_PATH.test(url.pathname);
	if (host === "cwe.mitre.org") return upper === "GET" && DEFINITION_PATH.test(url.pathname);
	if (host === "capec.mitre.org") return upper === "GET" && DEFINITION_PATH.test(url.pathname);
	if (host === "www.cisa.gov") {
		return upper === "GET" && url.pathname === "/sites/default/files/feeds/known_exploited_vulnerabilities.json";
	}
	if (host === "api.osv.dev") {
		if (upper === "GET" && OSV_VULN_PATH.test(url.pathname)) return true;
		return upper === "POST" && url.pathname === "/v1/query";
	}
	if (host === "api.first.org") return upper === "GET" && url.pathname === "/data/v1/epss";
	return false;
}

async function verifyKnowledgeHop(rawUrl: string, method: string, resolveHost: ResolveHost): Promise<ScopeCheck> {
	const url = normalizeHttpUrl(rawUrl);
	if (!isAllowedKnowledgeRequest(url, method)) {
		return {
			kind: "denied",
			reason: "not_in_scope",
			message: `URL is not in the knowledge source allowlist: ${url.url}`,
			url: url.url,
		};
	}
	let addresses: string[];
	try {
		addresses = await resolveHost(url.host);
		if (addresses.length === 0) {
			return { kind: "dns_failure", url, message: `DNS resolution returned no addresses for ${url.host}` };
		}
	} catch (error) {
		const message = error instanceof Error ? error.message : String(error);
		return { kind: "dns_failure", url, message: `DNS resolution failed for ${url.host}: ${message}` };
	}
	for (const address of addresses) {
		const category = classifyIpAddress(address);
		if (category !== null) {
			return {
				kind: "denied",
				reason: "private_address",
				message: `Knowledge source resolved to blocked address ${address} (${category})`,
				url: url.url,
			};
		}
	}
	return { kind: "allowed", url, addresses };
}

/** Default fetcher: bounded timeout/body, pinned public DNS, allowlisted HTTPS endpoints only. */
export function createKnowledgeFetcher(options: KnowledgeFetcherOptions = {}): KnowledgeFetcher {
	const resolveHost = options.resolveHost ?? resolveHostAddresses;
	return async (request) => {
		const headers: HeaderPair[] = [
			["Accept", "application/json, text/html;q=0.8, text/plain;q=0.6"],
			["User-Agent", "hiena-knowledge-grabber/0.1"],
			...(request.headers ?? []),
		];
		const verifyHop: HopCheck = async (rawUrl, method) => await verifyKnowledgeHop(rawUrl, method, resolveHost);
		const outcome = await sendGuardedRequest({
			method: request.method,
			url: request.url,
			headers,
			body: request.body ?? null,
			redirects: "follow",
			timeoutMs: request.timeoutMs,
			verifyHop,
			captureCap: request.maxBytes,
			...(request.signal === undefined ? {} : { signal: request.signal }),
		});
		if (outcome.kind === "denied") {
			throw new HienaError("knowledge_unavailable", outcome.message, {
				sourceUrl: request.url,
				reason: outcome.reason,
			});
		}
		const final = outcome.hops.at(-1);
		if (final === undefined) {
			throw new HienaError("knowledge_unavailable", "Knowledge source produced no response", {
				sourceUrl: request.url,
			});
		}
		const response = final.response;
		if (response === undefined) {
			throw new HienaError("knowledge_unavailable", final.error?.message ?? "Knowledge source request failed", {
				sourceUrl: request.url,
				...(final.error === undefined ? {} : { code: final.error.code }),
			});
		}
		return {
			status: response.status,
			body: response.body ?? Buffer.alloc(0),
			truncated: response.bodyTruncated ?? false,
			mime: response.mime ?? null,
		};
	};
}
