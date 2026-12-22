import { describe, expect, it } from "vitest";
import {
	checkScopeUrl,
	classifyIpAddress,
	defaultScopePolicy,
	evaluatePolicy,
	hostMatchesPattern,
	normalizeHostPattern,
	normalizeHttpUrl,
	type ScopePolicy,
	validateScopePolicy,
} from "../src/index.ts";

function policyWith(rules: ScopePolicy["rules"], allowPrivate = false): ScopePolicy {
	const policy = defaultScopePolicy("eng_test");
	policy.rules = rules;
	policy.network.allowPrivateAddresses = allowPrivate;
	return policy;
}

describe("URL and host normalization", () => {
	it("normalizes scheme, host case, trailing dot, IDN, and default ports", () => {
		expect(normalizeHttpUrl("HTTPS://App.Example.Test./api?q=1")).toMatchObject({
			url: "https://app.example.test/api?q=1",
			scheme: "https",
			host: "app.example.test",
			port: 443,
			pathname: "/api",
			path: "/api?q=1",
		});
		const idn = normalizeHttpUrl("https://BÜCHER.example/path");
		expect(idn.host).toBe("xn--bcher-kva.example");
		expect(normalizeHttpUrl("http://EXAMPLE.test:8080/a/../b").url).toBe("http://example.test:8080/b");
	});

	it("rejects malformed URLs, non-http schemes, embedded credentials, and bad ports", () => {
		expect(() => normalizeHttpUrl("not a url")).toThrow(/Invalid URL/);
		expect(() => normalizeHttpUrl("ftp://example.test/")).toThrow(/Unsupported URL scheme/);
		expect(() => normalizeHttpUrl("https://user:pass@example.test/")).toThrow(/credentials/);
		expect(() => normalizeHttpUrl("http://example.test:99999/")).toThrow(/Invalid URL/);
	});

	it("normalizes wildcard host patterns and rejects invalid ones", () => {
		expect(normalizeHostPattern("*.Example.TEST")).toBe("*.example.test");
		expect(normalizeHostPattern("Example.Test.")).toBe("example.test");
		expect(() => normalizeHostPattern("*example.test")).toThrow();
		expect(() => normalizeHostPattern("a.*.example.test")).toThrow();
		expect(() => normalizeHostPattern("*.example.test:443")).toThrow();
	});
});

describe("policy validation", () => {
	it("rejects unknown fields and invalid shapes", () => {
		expect(() => validateScopePolicy({ ...defaultScopePolicy("eng_test"), extra: true })).toThrow(/Unknown field/);
		expect(() => validateScopePolicy({ ...defaultScopePolicy("eng_test"), rules: [{ effect: "maybe" }] })).toThrow(
			/effect/,
		);
		expect(() =>
			validateScopePolicy({ ...defaultScopePolicy("eng_test"), rules: [{ effect: "allow", hosts: ["*"] }] }),
		).toThrow();
		expect(() =>
			validateScopePolicy({ ...defaultScopePolicy("eng_test"), rules: [{ effect: "allow", ports: [0] }] }),
		).toThrow();
		expect(() =>
			validateScopePolicy({ ...defaultScopePolicy("eng_test"), rules: [{ effect: "allow", paths: ["api"] }] }),
		).toThrow();
		expect(() =>
			validateScopePolicy({ ...defaultScopePolicy("eng_test"), network: { allowPrivateAddresses: "yes" } }),
		).toThrow();
		expect(() =>
			validateScopePolicy({
				...defaultScopePolicy("eng_test"),
				browser: { profileId: "../x", subresourcePolicy: "observe" },
			}),
		).toThrow();
	});
});

describe("policy evaluation", () => {
	const baseRules: ScopePolicy["rules"] = [
		{
			id: "allow-app",
			effect: "allow",
			hosts: ["app.example.test", "*.example.test"],
			schemes: ["https"],
			ports: [443],
			paths: ["/api"],
			methods: ["GET", "POST"],
		},
		{ id: "deny-billing", effect: "deny", hosts: ["billing.example.test"] },
	];

	it("is default deny with an empty rule list", () => {
		const result = evaluatePolicy(policyWith([]), {
			scheme: "https",
			host: "example.test",
			port: 443,
			pathname: "/",
			method: "GET",
		});
		expect(result.kind).toBe("denied");
		if (result.kind === "denied") expect(result.reason).toBe("not_in_scope");
	});

	it("matches exact and wildcard hosts (wildcard excludes apex) and path segment prefixes", () => {
		const policy = policyWith(baseRules);
		expect(hostMatchesPattern("*.example.test", "a.example.test")).toBe(true);
		expect(hostMatchesPattern("*.example.test", "a.b.example.test")).toBe(true);
		expect(hostMatchesPattern("*.example.test", "example.test")).toBe(false);
		const req = { scheme: "https" as const, port: 443, method: "GET" };
		expect(evaluatePolicy(policy, { ...req, host: "app.example.test", pathname: "/api" }).kind).toBe("allowed");
		expect(evaluatePolicy(policy, { ...req, host: "app.example.test", pathname: "/api/users" }).kind).toBe("allowed");
		expect(evaluatePolicy(policy, { ...req, host: "app.example.test", pathname: "/apix" }).kind).toBe("denied");
		expect(evaluatePolicy(policy, { ...req, host: "example.test", pathname: "/api" }).kind).toBe("denied");
	});

	it("applies deny-wins and reports specific denial reasons", () => {
		const policy = policyWith(baseRules);
		const allow = {
			scheme: "https" as const,
			host: "app.example.test",
			port: 443,
			pathname: "/api",
			method: "GET",
		};
		const denied = evaluatePolicy(policy, { ...allow, host: "billing.example.test", pathname: "/" });
		expect(denied).toMatchObject({ kind: "denied", reason: "not_in_scope", ruleId: "deny-billing" });
		expect(evaluatePolicy(policy, { ...allow, scheme: "http", port: 80 })).toMatchObject({
			kind: "denied",
			reason: "scheme_not_allowed",
		});
		expect(evaluatePolicy(policy, { ...allow, port: 8443 })).toMatchObject({
			kind: "denied",
			reason: "port_not_allowed",
		});
		expect(evaluatePolicy(policy, { ...allow, method: "DELETE" })).toMatchObject({
			kind: "denied",
			reason: "method_not_allowed",
		});
	});

	it("defaults allow rules to any method and scheme-default ports, and honors explicit method lists", () => {
		const policy = policyWith([{ effect: "allow", hosts: ["app.example.test"], paths: ["/"] }]);
		const base = { scheme: "https" as const, host: "app.example.test", pathname: "/x" };
		for (const method of ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]) {
			expect(evaluatePolicy(policy, { ...base, port: 443, method }).kind, method).toBe("allowed");
		}
		expect(evaluatePolicy(policy, { ...base, port: 8443, method: "GET" })).toMatchObject({
			kind: "denied",
			reason: "port_not_allowed",
		});
		const restricted = policyWith([{ effect: "allow", hosts: ["app.example.test"], paths: ["/"], methods: ["GET"] }]);
		expect(evaluatePolicy(restricted, { ...base, port: 443, method: "GET" }).kind).toBe("allowed");
		expect(evaluatePolicy(restricted, { ...base, port: 443, method: "POST" })).toMatchObject({
			kind: "denied",
			reason: "method_not_allowed",
		});
	});

	it("matches a deny rule with only a host on any port/method", () => {
		const policy = policyWith([
			{ effect: "allow", hosts: ["*.example.test"], ports: [443, 8443], paths: ["/"], methods: ["GET", "POST"] },
			{ effect: "deny", hosts: ["admin.example.test"] },
		]);
		const result = evaluatePolicy(policy, {
			scheme: "https",
			host: "admin.example.test",
			port: 8443,
			pathname: "/whatever",
			method: "POST",
		});
		expect(result).toMatchObject({ kind: "denied", reason: "not_in_scope" });
	});
});

describe("IP classification", () => {
	it("classifies loopback, private, link-local, metadata, and mapped addresses as blocked", () => {
		const blocked = [
			"127.0.0.1",
			"10.1.2.3",
			"172.16.0.1",
			"192.168.1.1",
			"169.254.169.254",
			"100.64.0.1",
			"0.0.0.0",
			"224.0.0.1",
			"255.255.255.255",
			"::1",
			"::",
			"fc00::1",
			"fd12::1",
			"fe80::1",
			"ff02::1",
			"::ffff:127.0.0.1",
			"::ffff:7f00:1",
			"::ffff:169.254.169.254",
		];
		for (const address of blocked) expect(classifyIpAddress(address), address).not.toBeNull();
		const publicAddresses = ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"];
		for (const address of publicAddresses) expect(classifyIpAddress(address), address).toBeNull();
	});
});

describe("checkScopeUrl with DNS and private-address policy", () => {
	it("allows an in-scope public address and returns the resolved addresses", async () => {
		const policy = policyWith([{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], ports: [443] }]);
		const check = await checkScopeUrl(policy, "https://app.example.test/", "GET", {
			resolveHost: async () => ["93.184.216.34"],
		});
		expect(check.kind).toBe("allowed");
		if (check.kind === "allowed") expect(check.addresses).toEqual(["93.184.216.34"]);
	});

	it("denies private resolved addresses unless explicitly allowed", async () => {
		const strict = policyWith([{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], ports: [443] }]);
		const denied = await checkScopeUrl(strict, "https://app.example.test/", "GET", {
			resolveHost: async () => ["127.0.0.1"],
		});
		expect(denied).toMatchObject({ kind: "denied", reason: "private_address" });
		const relaxed = policyWith(
			[{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], ports: [443] }],
			true,
		);
		const allowed = await checkScopeUrl(relaxed, "https://app.example.test/", "GET", {
			resolveHost: async () => ["127.0.0.1"],
		});
		expect(allowed.kind).toBe("allowed");
	});

	it("reports DNS failures separately", async () => {
		const policy = policyWith([{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], ports: [443] }]);
		const check = await checkScopeUrl(policy, "https://app.example.test/", "GET", {
			resolveHost: async () => {
				throw new Error("NXDOMAIN");
			},
		});
		expect(check.kind).toBe("dns_failure");
	});

	it("marks denied hops as redirect_blocked when asked", async () => {
		const policy = policyWith(
			[{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], ports: [443] }],
			true,
		);
		const check = await checkScopeUrl(policy, "https://other.test/", "GET", {
			resolveHost: async () => ["127.0.0.1"],
			blockedAsRedirect: true,
		});
		expect(check).toMatchObject({ kind: "denied", reason: "redirect_blocked" });
	});
});
