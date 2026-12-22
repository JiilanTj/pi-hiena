// Engagement scope policy: shape, validation, URL/host normalization, and matcher evaluation.

import { HienaError } from "../errors.ts";

/** Allowed or denied rule effect; deny wins over allow. */
export type ScopeEffect = "allow" | "deny";

/** One matcher rule; omitted fields match any value except safe-method and default-port defaults. */
export interface ScopeRule {
	id?: string;
	effect: ScopeEffect;
	hosts?: string[];
	schemes?: ("http" | "https")[];
	ports?: number[];
	paths?: string[];
	methods?: string[];
}

/** Request rate and concurrency budgets. */
export interface ScopeLimits {
	requestsPerSecond: number;
	perHostPerSecond: number;
	maxConcurrent: number;
}

/** Network-related policy switches. */
export interface ScopeNetwork {
	allowPrivateAddresses: boolean;
}

/** Browser profile and subresource capture policy. */
export interface ScopeBrowser {
	profileId: string;
	subresourcePolicy: "observe" | "block_outside";
}

/** Extra redaction headers added by the user; the fixed set always applies. */
export interface ScopeRedaction {
	extraHeaders: string[];
}

/** The complete versioned scope policy stored in `scope_revisions.policy_json`. */
export interface ScopePolicy {
	rules: ScopeRule[];
	limits: ScopeLimits;
	network: ScopeNetwork;
	browser: ScopeBrowser;
	redaction: ScopeRedaction;
}

/** Normalized HTTP URL used by scope checks, clients and display. */
export interface NormalizedUrl {
	url: string;
	scheme: "http" | "https";
	host: string;
	port: number;
	pathname: string;
	path: string;
}

/** Result of evaluating a request against the policy rules (before DNS and limits). */
export type ScopeEvaluation =
	| { kind: "allowed" }
	| {
			kind: "denied";
			reason: "not_in_scope" | "method_not_allowed" | "port_not_allowed" | "scheme_not_allowed";
			message: string;
			ruleId?: string;
	  };

export const SAFE_METHODS: readonly string[] = ["GET", "HEAD", "OPTIONS"];
const SUPPORTED_SCHEMES = new Set(["http", "https"]);
const PROFILE_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/;

/** Builds the initial default-deny policy for a new engagement. */
export function defaultScopePolicy(profileId: string): ScopePolicy {
	return {
		rules: [],
		limits: { requestsPerSecond: 5, perHostPerSecond: 2, maxConcurrent: 4 },
		network: { allowPrivateAddresses: false },
		browser: { profileId, subresourcePolicy: "observe" },
		redaction: { extraHeaders: [] },
	};
}

/** Returns a deep copy of a policy. */
export function clonePolicy(policy: ScopePolicy): ScopePolicy {
	return structuredClone(policy);
}

/** Normalizes an exact host (lowercase, no trailing dot, IDN to punycode, IPv6 bracketed). */
export function normalizeHostname(host: string): string {
	const trimmed = host.trim();
	if (trimmed === "") throw new HienaError("invalid_arguments", "Host must not be empty");
	if (trimmed.includes("*"))
		throw new HienaError("invalid_arguments", `Host wildcard is only allowed as '*.': ${host}`);
	const candidate = trimmed.includes(":") && !trimmed.startsWith("[") ? `[${trimmed}]` : trimmed;
	let parsed: URL;
	try {
		parsed = new URL(`http://${candidate}`);
	} catch {
		throw new HienaError("invalid_arguments", `Invalid host: ${host}`);
	}
	if (parsed.username !== "" || parsed.password !== "" || parsed.port !== "" || parsed.pathname !== "/") {
		throw new HienaError("invalid_arguments", `Invalid host: ${host}`);
	}
	let normalized = parsed.hostname.toLowerCase();
	if (normalized.endsWith(".")) normalized = normalized.slice(0, -1);
	if (normalized === "" || normalized.endsWith(".."))
		throw new HienaError("invalid_arguments", `Invalid host: ${host}`);
	return normalized;
}

/** Normalizes a policy host pattern: exact host or `*.subdomain` wildcard. */
export function normalizeHostPattern(pattern: string): string {
	const trimmed = pattern.trim();
	if (trimmed.startsWith("*.")) {
		const base = trimmed.slice(2);
		if (base === "" || base.includes("*"))
			throw new HienaError("invalid_arguments", `Invalid host pattern: ${pattern}`);
		return `*.${normalizeHostname(base)}`;
	}
	return normalizeHostname(trimmed);
}

/** Parses and canonicalizes an http(s) URL, rejecting credentials and other schemes. */
export function normalizeHttpUrl(rawUrl: string): NormalizedUrl {
	let parsed: URL;
	try {
		parsed = new URL(rawUrl);
	} catch {
		throw new HienaError("invalid_arguments", `Invalid URL: ${rawUrl}`);
	}
	const protocol = parsed.protocol.toLowerCase();
	if (protocol !== "http:" && protocol !== "https:") {
		throw new HienaError("invalid_arguments", `Unsupported URL scheme: ${parsed.protocol}`);
	}
	if (parsed.username !== "" || parsed.password !== "") {
		throw new HienaError("invalid_arguments", "URLs with embedded credentials are not allowed");
	}
	const scheme = protocol === "https:" ? "https" : "http";
	let host = parsed.hostname.toLowerCase();
	let trailingDots = 0;
	while (host.endsWith(".")) {
		host = host.slice(0, -1);
		trailingDots++;
	}
	if (trailingDots > 1 || host === "") throw new HienaError("invalid_arguments", `Invalid URL host: ${rawUrl}`);
	const defaultPort = scheme === "https" ? 443 : 80;
	const port = parsed.port === "" ? defaultPort : Number(parsed.port);
	if (!Number.isInteger(port) || port < 1 || port > 65535)
		throw new HienaError("invalid_arguments", `Invalid port: ${rawUrl}`);
	const pathname = parsed.pathname === "" ? "/" : parsed.pathname;
	const path = `${pathname}${parsed.search}`;
	const hostForUrl = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
	const portPart = port === defaultPort ? "" : `:${port}`;
	const url = `${scheme}://${hostForUrl}${portPart}${path}`;
	return { url, scheme, host, port, pathname, path };
}

/** Validates unknown input into a complete policy, rejecting unknown fields with invalid_arguments. */
export function validateScopePolicy(input: unknown, expectedProfileId?: string): ScopePolicy {
	const value = expectRecord(input, "policy");
	expectKnownKeys(value, new Set(["rules", "limits", "network", "browser", "redaction"]), "policy");

	if (!Array.isArray(value.rules)) throw new HienaError("invalid_arguments", "policy.rules must be an array");
	const rules = value.rules.map((rule, index) => validateRule(rule, index));

	const limitsRecord = expectRecord(value.limits, "policy.limits");
	expectKnownKeys(limitsRecord, new Set(["requestsPerSecond", "perHostPerSecond", "maxConcurrent"]), "policy.limits");
	const requestsPerSecond = expectPositiveNumber(limitsRecord.requestsPerSecond, "policy.limits.requestsPerSecond");
	const perHostPerSecond = expectPositiveNumber(limitsRecord.perHostPerSecond, "policy.limits.perHostPerSecond");
	const maxConcurrent = expectPositiveNumber(limitsRecord.maxConcurrent, "policy.limits.maxConcurrent");
	if (!Number.isInteger(maxConcurrent))
		throw new HienaError("invalid_arguments", "policy.limits.maxConcurrent must be an integer");

	const networkRecord = expectRecord(value.network, "policy.network");
	expectKnownKeys(networkRecord, new Set(["allowPrivateAddresses"]), "policy.network");
	if (typeof networkRecord.allowPrivateAddresses !== "boolean") {
		throw new HienaError("invalid_arguments", "policy.network.allowPrivateAddresses must be a boolean");
	}

	const browserRecord = expectRecord(value.browser, "policy.browser");
	expectKnownKeys(browserRecord, new Set(["profileId", "subresourcePolicy"]), "policy.browser");
	if (typeof browserRecord.profileId !== "string" || !PROFILE_ID_PATTERN.test(browserRecord.profileId)) {
		throw new HienaError("invalid_arguments", "policy.browser.profileId must match [A-Za-z0-9_-]{1,128}");
	}
	if (expectedProfileId !== undefined && browserRecord.profileId !== expectedProfileId) {
		throw new HienaError("invalid_arguments", "policy.browser.profileId cannot be changed in phase 1");
	}
	if (browserRecord.subresourcePolicy !== "observe" && browserRecord.subresourcePolicy !== "block_outside") {
		throw new HienaError("invalid_arguments", "policy.browser.subresourcePolicy must be observe or block_outside");
	}

	const redactionRecord = expectRecord(value.redaction, "policy.redaction");
	expectKnownKeys(redactionRecord, new Set(["extraHeaders"]), "policy.redaction");
	if (
		!Array.isArray(redactionRecord.extraHeaders) ||
		redactionRecord.extraHeaders.some((item) => typeof item !== "string" || item.trim() === "")
	) {
		throw new HienaError("invalid_arguments", "policy.redaction.extraHeaders must be an array of non-empty strings");
	}
	const extraHeaders = redactionRecord.extraHeaders.map((item) => (item as string).trim().toLowerCase());

	return {
		rules,
		limits: { requestsPerSecond, perHostPerSecond, maxConcurrent },
		network: { allowPrivateAddresses: networkRecord.allowPrivateAddresses },
		browser: {
			profileId: browserRecord.profileId,
			subresourcePolicy: browserRecord.subresourcePolicy,
		},
		redaction: { extraHeaders },
	};
}

function validateRule(input: unknown, index: number): ScopeRule {
	const value = expectRecord(input, `policy.rules[${index}]`);
	expectKnownKeys(
		value,
		new Set(["id", "effect", "hosts", "schemes", "ports", "paths", "methods"]),
		`policy.rules[${index}]`,
	);
	if (value.effect !== "allow" && value.effect !== "deny") {
		throw new HienaError("invalid_arguments", `policy.rules[${index}].effect must be allow or deny`);
	}
	const rule: ScopeRule = { effect: value.effect };
	if (value.id !== undefined) {
		if (typeof value.id !== "string" || value.id.trim() === "") {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].id must be a non-empty string`);
		}
		rule.id = value.id;
	}
	if (value.hosts !== undefined) {
		if (!Array.isArray(value.hosts) || value.hosts.length === 0) {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].hosts must be a non-empty array`);
		}
		rule.hosts = value.hosts.map((host, hostIndex) => {
			if (typeof host !== "string")
				throw new HienaError("invalid_arguments", `policy.rules[${index}].hosts[${hostIndex}] must be a string`);
			return normalizeHostPattern(host);
		});
	}
	if (value.schemes !== undefined) {
		if (!Array.isArray(value.schemes) || value.schemes.length === 0) {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].schemes must be a non-empty array`);
		}
		rule.schemes = value.schemes.map((scheme, schemeIndex) => {
			if (scheme !== "http" && scheme !== "https") {
				throw new HienaError(
					"invalid_arguments",
					`policy.rules[${index}].schemes[${schemeIndex}] must be http or https`,
				);
			}
			return scheme;
		});
	}
	if (value.ports !== undefined) {
		if (!Array.isArray(value.ports) || value.ports.length === 0) {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].ports must be a non-empty array`);
		}
		rule.ports = value.ports.map((port, portIndex) => {
			if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
				throw new HienaError(
					"invalid_arguments",
					`policy.rules[${index}].ports[${portIndex}] must be an integer 1-65535`,
				);
			}
			return port;
		});
	}
	if (value.paths !== undefined) {
		if (!Array.isArray(value.paths) || value.paths.length === 0) {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].paths must be a non-empty array`);
		}
		rule.paths = value.paths.map((path, pathIndex) => {
			if (typeof path !== "string" || !path.startsWith("/")) {
				throw new HienaError("invalid_arguments", `policy.rules[${index}].paths[${pathIndex}] must start with /`);
			}
			return path;
		});
	}
	if (value.methods !== undefined) {
		if (!Array.isArray(value.methods) || value.methods.length === 0) {
			throw new HienaError("invalid_arguments", `policy.rules[${index}].methods must be a non-empty array`);
		}
		rule.methods = value.methods.map((method, methodIndex) => {
			if (typeof method !== "string" || !/^[A-Za-z]+$/.test(method)) {
				throw new HienaError(
					"invalid_arguments",
					`policy.rules[${index}].methods[${methodIndex}] must be an HTTP method token`,
				);
			}
			return method.toUpperCase();
		});
	}
	return rule;
}

function expectRecord(value: unknown, label: string): Record<string, unknown> {
	if (typeof value !== "object" || value === null || Array.isArray(value)) {
		throw new HienaError("invalid_arguments", `${label} must be an object`);
	}
	return value as Record<string, unknown>;
}

function expectKnownKeys(record: Record<string, unknown>, allowed: Set<string>, label: string): void {
	for (const key of Object.keys(record)) {
		if (!allowed.has(key)) throw new HienaError("invalid_arguments", `Unknown field in ${label}: ${key}`);
	}
}

function expectPositiveNumber(value: unknown, label: string): number {
	if (typeof value !== "number" || !Number.isFinite(value) || value <= 0) {
		throw new HienaError("invalid_arguments", `${label} must be a positive number`);
	}
	return value;
}

interface RequestParts {
	scheme: "http" | "https";
	host: string;
	port: number;
	pathname: string;
	method: string;
}

/** Tests whether a normalized host matches an exact or `*.` pattern (apex not matched by wildcard). */
export function hostMatchesPattern(pattern: string, host: string): boolean {
	if (pattern.startsWith("*.")) {
		const base = pattern.slice(2);
		return host.length > base.length + 1 && host.endsWith(`.${base}`);
	}
	return pattern === host;
}

function pathMatchesPrefix(prefix: string, pathname: string): boolean {
	if (prefix === "/") return pathname.startsWith("/");
	if (prefix.endsWith("/")) return pathname.startsWith(prefix);
	return pathname === prefix || pathname.startsWith(`${prefix}/`);
}

function ruleDimensions(rule: ScopeRule, req: RequestParts, allowRule: boolean) {
	const hostsOk = rule.hosts === undefined || rule.hosts.some((pattern) => hostMatchesPattern(pattern, req.host));
	const pathsOk = rule.paths === undefined || rule.paths.some((prefix) => pathMatchesPrefix(prefix, req.pathname));
	const schemesOk = rule.schemes === undefined || rule.schemes.includes(req.scheme);
	let portsOk: boolean;
	if (rule.ports !== undefined) {
		portsOk = rule.ports.includes(req.port);
	} else if (allowRule) {
		const defaultPort = req.scheme === "https" ? 443 : 80;
		portsOk = req.port === defaultPort;
	} else {
		portsOk = true;
	}
	let methodsOk: boolean;
	if (rule.methods !== undefined) {
		methodsOk = rule.methods.includes(req.method);
	} else if (allowRule) {
		methodsOk = SAFE_METHODS.includes(req.method);
	} else {
		methodsOk = true;
	}
	return { hostsOk, pathsOk, schemesOk, portsOk, methodsOk };
}

/** Evaluates URL parts against the policy rules (deny-wins, default-deny, safe methods default). */
export function evaluatePolicy(policy: ScopePolicy, req: RequestParts): ScopeEvaluation {
	for (const rule of policy.rules) {
		if (rule.effect !== "deny") continue;
		const dims = ruleDimensions(rule, req, false);
		if (dims.hostsOk && dims.pathsOk && dims.schemesOk && dims.portsOk && dims.methodsOk) {
			return {
				kind: "denied",
				reason: "not_in_scope",
				message: "Request matched a deny rule",
				...(rule.id === undefined ? {} : { ruleId: rule.id }),
			};
		}
	}
	let fallback: Extract<ScopeEvaluation, { kind: "denied" }> | undefined;
	let fallbackRank = 0;
	for (const rule of policy.rules) {
		if (rule.effect !== "allow") continue;
		const dims = ruleDimensions(rule, req, true);
		if (dims.hostsOk && dims.pathsOk && dims.schemesOk && dims.portsOk && dims.methodsOk) {
			return { kind: "allowed" };
		}
		if (!dims.hostsOk || !dims.pathsOk) continue;
		let candidate: Extract<ScopeEvaluation, { kind: "denied" }> | undefined;
		let rank = 0;
		if (!dims.schemesOk) {
			candidate = { kind: "denied", reason: "scheme_not_allowed", message: "URL scheme is not allowed by scope" };
			rank = 1;
		} else if (!dims.portsOk) {
			candidate = { kind: "denied", reason: "port_not_allowed", message: "URL port is not allowed by scope" };
			rank = 2;
		} else if (!dims.methodsOk) {
			candidate = { kind: "denied", reason: "method_not_allowed", message: "HTTP method is not allowed by scope" };
			rank = 3;
		}
		if (candidate !== undefined && rank > fallbackRank) {
			fallback = rule.id === undefined ? candidate : { ...candidate, ruleId: rule.id };
			fallbackRank = rank;
		}
	}
	return fallback ?? { kind: "denied", reason: "not_in_scope", message: "No scope rule allows this request" };
}

/** Validates the request method token for tool inputs. */
export function normalizeMethod(method: string): string {
	const trimmed = method.trim().toUpperCase();
	if (!/^[A-Z]+$/.test(trimmed)) throw new HienaError("invalid_arguments", `Invalid HTTP method: ${method}`);
	return trimmed;
}

export { SUPPORTED_SCHEMES };
