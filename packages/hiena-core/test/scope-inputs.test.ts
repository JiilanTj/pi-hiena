import { afterEach, describe, expect, it } from "vitest";
import {
	extractScopeTargetsFromText,
	HienaService,
	isPrivateHost,
	parseScopeSpecs,
	type ScopePolicy,
	splitScopeInput,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanup: (() => Promise<void> | void) | null = null;
afterEach(async () => {
	await cleanup?.();
	cleanup = null;
});

describe("scope input parsing and extraction", () => {
	it("parses hosts, wildcards, URLs, and private hosts into allow rules", () => {
		const parsed = parseScopeSpecs([
			"example.com",
			"*.example.com",
			"https://app.example.com/api",
			"http://127.0.0.1:8080/check",
			"localhost",
		]);
		expect(parsed.hasPrivateHost).toBe(true);
		expect(parsed.rules).toEqual([
			{ effect: "allow", hosts: ["example.com"] },
			{ effect: "allow", hosts: ["*.example.com"] },
			{ effect: "allow", hosts: ["app.example.com"], schemes: ["https"], paths: ["/api"] },
			{ effect: "allow", hosts: ["127.0.0.1"], schemes: ["http"], ports: [8080], paths: ["/check"] },
			{ effect: "allow", hosts: ["localhost"] },
		]);
		expect(parseScopeSpecs(["example.test"]).hasPrivateHost).toBe(false);
		expect(isPrivateHost("10.0.0.5")).toBe(true);
		expect(isPrivateHost("192.168.1.10")).toBe(true);
		expect(isPrivateHost("8.8.8.8")).toBe(false);
		expect(() => parseScopeSpecs([])).toThrow();
		expect(() => parseScopeSpecs(["bad host"])).toThrow();
		expect(() => parseScopeSpecs(["example.com..evil"])).toThrow();
		expect(splitScopeInput(" example.com,\n*.example.com  https://a.example.com/x ")).toEqual([
			"example.com",
			"*.example.com",
			"https://a.example.com/x",
		]);
	});

	it("extracts URLs, wildcards, IPs, and domains from pasted bounty text without emails", () => {
		const text = `Ada bug bounty. Detail program: https://platform.example/program/123.
			Contact security@example.com for questions.
			Scope:
			- example.com
			- *.staging.example.com
			- https://app.example.com/api/v1.
			- http://10.0.0.5/health
			- 198.51.100.7
			- not a target maybe script.js
			Out of scope: out.example.com`;
		const targets = extractScopeTargetsFromText(text);
		expect(targets).toContain("https://platform.example/program/123");
		expect(targets).toContain("https://app.example.com/api/v1");
		expect(targets).toContain("*.staging.example.com");
		expect(targets).toContain("http://10.0.0.5/health");
		expect(targets).toContain("198.51.100.7");
		expect(targets).toContain("example.com");
		expect(targets).toContain("out.example.com");
		expect(targets).not.toContain("security@example.com");
		expect(targets).not.toContain("staging.example.com");
		expect(new Set(targets).size).toBe(targets.length);
		expect(extractScopeTargetsFromText("tidak ada target di sini")).toEqual([]);
	});
});

describe("scope control actions", () => {
	it("returns the current scope and adds user-confirmed allow rules with audit", async () => {
		const test = createTestEngagement({ name: "scope-actions" });
		const service = new HienaService({ paths: test.paths });
		cleanup = async () => {
			await service.close();
			test.cleanup();
		};
		const before = (await service.handleControl("scope_get")) as unknown as {
			engagement: { id: string; name: string };
			revision: number;
			policy: ScopePolicy;
		};
		expect(before.engagement).toEqual({ id: test.engagement.id, name: "scope-actions" });
		expect(before.revision).toBe(2);
		expect(before.policy.rules).toEqual([]);
		const added = (await service.handleControl("scope_add_allow", {
			specs: ["example.com", "*.example.com", "127.0.0.1"],
			allowPrivate: true,
			note: "test: prompt scope",
		})) as unknown as { revision: number; rulesAdded: number; hasPrivateHost: boolean };
		expect(added).toMatchObject({ revision: 3, rulesAdded: 3, hasPrivateHost: true });
		const after = (await service.handleControl("scope_get")) as unknown as {
			revision: number;
			policy: ScopePolicy;
		};
		expect(after.revision).toBe(3);
		expect(after.policy.rules).toHaveLength(3);
		expect(after.policy.network.allowPrivateAddresses).toBe(true);
		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.actor === "user" &&
					event.action === "scope_revision_created" &&
					event.detail?.note === "test: prompt scope",
			),
		).toBe(true);

		const privateWithoutFlag = (await service.handleControl("scope_add_allow", {
			specs: ["localhost"],
		})) as unknown as { revision: number; hasPrivateHost: boolean };
		expect(privateWithoutFlag).toMatchObject({ revision: 4, hasPrivateHost: true });
		const current = (await service.handleControl("scope_get")) as unknown as {
			policy: ScopePolicy;
		};
		expect(current.policy.network.allowPrivateAddresses).toBe(true);

		await expect(service.handleControl("scope_add_allow", { specs: ["bad host"] })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(service.handleControl("scope_add_allow", { specs: [] })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(
			service.handleControl("scope_add_allow", { specs: ["example.com"], allowPrivate: "yes" }),
		).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(
			service.handleControl("scope_add_allow", { specs: ["example.com"], bogus: true }),
		).rejects.toMatchObject({ code: "invalid_arguments" });
	});
});
