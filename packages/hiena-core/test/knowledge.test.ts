// knowledge_grabber tests: curated search, allowlisted live lookups, bounds, and audit.

import { afterEach, describe, expect, it } from "vitest";
import {
	HienaService,
	isAllowedKnowledgeRequest,
	type KnowledgeFetcher,
	type KnowledgeFetchRequest,
	type KnowledgeFetchResponse,
	normalizeHttpUrl,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanup: (() => Promise<void> | void) | null = null;
afterEach(async () => {
	await cleanup?.();
	cleanup = null;
});

function responseJson(value: unknown, status = 200): KnowledgeFetchResponse {
	return { status, body: Buffer.from(JSON.stringify(value), "utf8"), truncated: false, mime: "application/json" };
}

function responseHtml(html: string, status = 200): KnowledgeFetchResponse {
	return { status, body: Buffer.from(html, "utf8"), truncated: false, mime: "text/html" };
}

function response404(): KnowledgeFetchResponse {
	return { status: 404, body: Buffer.from("not found"), truncated: false, mime: "text/plain" };
}

function setup(fetcher: KnowledgeFetcher): { service: HienaService; close: () => Promise<void> } {
	const test = createTestEngagement({ name: "knowledge-test" });
	const service = new HienaService({ paths: test.paths, knowledgeFetcher: fetcher });
	cleanup = async () => {
		await service.close();
		test.cleanup();
	};
	return { service, close: async () => await service.close() };
}

async function grab(service: HienaService, args: unknown, toolCallId = "call-knowledge"): Promise<ToolResult> {
	return await service.dispatchTool("knowledge_grabber", args, { toolCallId, sessionId: "test-session" });
}

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

interface KnowledgeDetails {
	mode: string;
	source: string;
	query?: string;
	results: Array<{
		id: string;
		title: string;
		source: string;
		sources: string[];
		url: string;
		summary: string;
		checks?: string[];
		references?: string[];
		keyPoints?: string[];
		cwes?: string[];
		fetched?: boolean;
	}>;
	hint: string;
	note?: string;
}

describe("knowledge_grabber local curated search", () => {
	it("returns actionable XSS knowledge with creative checks, references, and audit events", async () => {
		const calls: KnowledgeFetchRequest[] = [];
		const { service } = setup(async (request) => {
			calls.push(request);
			throw new Error("local knowledge must not fetch network");
		});
		const result = await grab(service, { query: "XSS" });
		const data = details<KnowledgeDetails>(result);
		expect(data.mode).toBe("local");
		expect(data.source).toBe("all");
		expect(calls).toHaveLength(0);
		expect(data.results[0]?.id).toBe("xss");
		expect(data.results[0]?.summary).toMatch(/output-context/i);
		expect(data.results[0]?.checks?.length).toBeGreaterThan(4);
		expect(data.results[0]?.checks?.join(" ")).toMatch(/creative|mutation|DOM|postMessage/i);
		expect(
			data.results[0]?.references?.some((url) => url.includes("Cross_Site_Scripting_Prevention_Cheat_Sheet")),
		).toBe(true);
		expect(data.hint).toMatch(/untrusted reference notes/i);

		const audit = service.engagement().store.listAudit();
		expect(audit.some((event) => event.action === "tool_call" && event.toolCallId === "call-knowledge")).toBe(true);
		expect(
			audit.some(
				(event) =>
					event.action === "knowledge_lookup" &&
					event.actor === "agent" &&
					event.detail?.source === "all" &&
					event.detail?.mode === "local",
			),
		).toBe(true);
	});

	it("supports source filters and topic discovery for frameworks and other domains", async () => {
		const { service } = setup(async () => {
			throw new Error("unexpected fetch");
		});
		const api = details<KnowledgeDetails>(await grab(service, { query: "authorization", source: "owasp-api" }));
		expect(api.mode).toBe("local");
		expect(api.results.length).toBeGreaterThan(0);
		expect(api.results.every((entry) => entry.sources.includes("owasp-api"))).toBe(true);

		const llm = details<KnowledgeDetails>(await grab(service, { query: "prompt injection" }));
		expect(llm.results.some((entry) => entry.id === "prompt-injection")).toBe(true);
		expect(llm.results.some((entry) => entry.id === "owasp-llm-top10-2026")).toBe(true);

		const web3 = details<KnowledgeDetails>(await grab(service, { query: "reentrancy" }));
		expect(web3.results.some((entry) => entry.id === "reentrancy")).toBe(true);
		expect(web3.results[0]?.summary).toMatch(/re-enter|reentrancy|callback/i);

		const top25 = details<KnowledgeDetails>(await grab(service, { query: "CWE top 25 2026" }));
		expect(top25.results.some((entry) => entry.id === "cwe-top25-2026")).toBe(true);
		const cwe = top25.results.find((entry) => entry.id === "cwe-top25-2026");
		expect(cwe?.summary).toContain("CWE-79");

		const overview = details<KnowledgeDetails>(await grab(service, { source: "owasp-smart-contract" }));
		expect(overview.results.some((entry) => entry.id === "owasp-smart-contract-top10-2026")).toBe(true);
	});

	it("validates arguments and rejects arbitrary URLs or unknown fields", async () => {
		const { service } = setup(async () => {
			throw new Error("unexpected fetch");
		});
		await expect(grab(service, { query: "XSS", url: "https://evil.example" })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(grab(service, { source: "not-a-source", query: "x" })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(grab(service, {})).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(grab(service, { query: "x".repeat(600) })).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(grab(service, { source: "cve", id: "not-a-cve" })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
	});
});

describe("knowledge_grabber live source allowlist", () => {
	it("allows only fixed HTTPS knowledge endpoints and blocks arbitrary hosts/paths/methods", () => {
		const allowed = [
			["https://cveawg.mitre.org/api/cve/CVE-2024-3400", "GET"],
			["https://cwe.mitre.org/data/definitions/79.html", "GET"],
			["https://capec.mitre.org/data/definitions/19.html", "GET"],
			["https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", "GET"],
			["https://api.osv.dev/v1/vulns/GHSA-xxxx-xxxx-xxxx", "GET"],
			["https://api.osv.dev/v1/query", "POST"],
			["https://api.first.org/data/v1/epss?cve=CVE-2024-3400", "GET"],
		] as const;
		for (const [url, method] of allowed) {
			expect(isAllowedKnowledgeRequest(normalizeHttpUrl(url), method), `${method} ${url}`).toBe(true);
		}
		const rejected = [
			["https://example.com/", "GET"],
			["http://cveawg.mitre.org/api/cve/CVE-2024-3400", "GET"],
			["https://cveawg.mitre.org/api/cve/anything", "GET"],
			["https://cwe.mitre.org/data/definitions/79.html/extra", "GET"],
			["https://api.osv.dev/v1/query", "GET"],
			["https://www.cisa.gov/", "GET"],
			["https://api.first.org/data/v1/epss", "POST"],
		] as const;
		for (const [url, method] of rejected) {
			expect(isAllowedKnowledgeRequest(normalizeHttpUrl(url), method), `${method} ${url}`).toBe(false);
		}
	});

	it("looks up CVE.org records, maps fields, and handles not-found/unavailable errors", async () => {
		const requests: KnowledgeFetchRequest[] = [];
		const { service } = setup(async (request) => {
			requests.push(request);
			if (request.url.endsWith("/CVE-2024-3400")) {
				return responseJson({
					dataType: "CVE_RECORD",
					dataVersion: "5.1",
					cveMetadata: {
						cveId: "CVE-2024-3400",
						state: "PUBLISHED",
						assignerShortName: "palantir",
						published: "2024-04-12T07:00:00Z",
					},
					containers: {
						cna: {
							descriptions: [
								{ lang: "en", value: "A command injection vulnerability in PAN-OS GlobalProtect." },
							],
							affected: [{ vendor: "Palo Alto Networks", product: "PAN-OS" }],
							problemTypes: [{ descriptions: [{ cweId: "CWE-77", description: "Command injection" }] }],
							references: [{ url: "https://security.paloaltonetworks.com/CVE-2024-3400" }],
						},
						adp: [],
					},
				});
			}
			if (request.url.endsWith("/CVE-2024-9998")) throw new Error("network down");
			return response404();
		});
		const result = details<KnowledgeDetails>(await grab(service, { source: "cve", id: "cve-2024-3400" }));
		expect(requests[0]?.url).toBe("https://cveawg.mitre.org/api/cve/CVE-2024-3400");
		expect(requests[0]?.method).toBe("GET");
		expect(result.mode).toBe("live");
		expect(result.results[0]).toMatchObject({
			id: "CVE-2024-3400",
			source: "cve",
			fetched: true,
		});
		expect(result.results[0]?.summary).toContain("command injection");
		expect(result.results[0]?.cwes).toEqual(["CWE-77"]);
		expect(result.results[0]?.keyPoints?.join(" ")).toContain("Palo Alto Networks/PAN-OS");
		expect(result.results[0]?.references).toContain("https://security.paloaltonetworks.com/CVE-2024-3400");

		await expect(grab(service, { source: "cve", id: "CVE-2099-0001" })).rejects.toMatchObject({
			code: "knowledge_not_found",
		});
		await expect(grab(service, { source: "cve", id: "CVE-2024-9998" })).rejects.toMatchObject({
			code: "knowledge_unavailable",
		});
	});

	it("looks up CWE and CAPEC definitions from allowlisted MITRE pages", async () => {
		const requests: KnowledgeFetchRequest[] = [];
		const { service } = setup(async (request) => {
			requests.push(request);
			if (request.url.includes("cwe.mitre.org")) {
				return responseHtml(
					"<html><head><title>CWE-79: Improper Neutralization of Input During Web Page Generation</title></head><body><script>bad()</script><h2>Description</h2><p>Cross-site scripting weakness.</p></body></html>",
				);
			}
			return responseHtml(
				"<html><head><title>CAPEC-19: Embedding Scripts within Scripts</title></head><body><h2>Description</h2><p>Attack pattern description.</p></body></html>",
			);
		});
		const cwe = details<KnowledgeDetails>(await grab(service, { source: "cwe", id: "CWE-79" }));
		expect(requests[0]?.url).toBe("https://cwe.mitre.org/data/definitions/79.html");
		expect(cwe.results[0]?.title).toContain("CWE-79");
		expect(cwe.results[0]?.summary).toContain("Cross-site scripting weakness");
		expect(cwe.results[0]?.summary).not.toContain("bad()");
		const capec = details<KnowledgeDetails>(await grab(service, { source: "capec", id: "CAPEC-19" }));
		expect(requests[1]?.url).toBe("https://capec.mitre.org/data/definitions/19.html");
		expect(capec.results[0]?.title).toContain("CAPEC-19");
	});

	it("filters CISA KEV by CVE ID or keywords", async () => {
		const { service } = setup(async () =>
			responseJson({
				vulnerabilities: [
					{
						cveID: "CVE-2024-0001",
						vendorProject: "Acme",
						product: "Widget",
						name: "Acme Widget RCE",
						shortDescription: "Remote code execution in Acme Widget.",
						dateAdded: "2024-01-01",
						dueDate: "2024-01-22",
						requiredAction: "Apply updates per vendor instructions.",
						knownRansomwareCampaignUse: "Known",
					},
					{
						cveID: "CVE-2024-0002",
						vendorProject: "Other",
						product: "Thing",
						name: "Other Thing issue",
						shortDescription: "Other issue.",
						dateAdded: "2024-02-01",
					},
				],
			}),
		);
		const byId = details<KnowledgeDetails>(await grab(service, { source: "kev", id: "CVE-2024-0001" }));
		expect(byId.results[0]?.title).toContain("Acme Widget");
		expect(byId.results[0]?.keyPoints).toContain("knownRansomwareCampaignUse: Known");
		const byCveQuery = details<KnowledgeDetails>(await grab(service, { source: "kev", query: "CVE-2024-0002" }));
		expect(byCveQuery.results[0]?.id).toBe("CVE-2024-0002");
		const byKeyword = details<KnowledgeDetails>(await grab(service, { source: "kev", query: "acme widget" }));
		expect(byKeyword.results).toHaveLength(1);
		expect(byKeyword.results[0]?.id).toBe("CVE-2024-0001");
		await expect(grab(service, { source: "kev", id: "CVE-2099-9999" })).rejects.toMatchObject({
			code: "knowledge_not_found",
		});
	});

	it("queries OSV by advisory ID or package/version with bounded POST body", async () => {
		const requests: KnowledgeFetchRequest[] = [];
		const { service } = setup(async (request) => {
			requests.push(request);
			if (request.url.includes("/v1/vulns/")) {
				return responseJson({
					id: "GHSA-xxxx-xxxx-xxxx",
					summary: "Example package vulnerability",
					details: "Detailed advisory.",
					aliases: ["CVE-2024-9999"],
					severity: [{ type: "CVSS_V3", score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" }],
					affected: [{ package: { name: "lodash", ecosystem: "npm" } }],
					references: [{ url: "https://example.invalid/advisory" }],
				});
			}
			return responseJson({
				vulns: [
					{
						id: "OSV-2024-1",
						summary: "Package issue",
						details: "Package details",
						aliases: ["CVE-2024-1111"],
						affected: [{ package: { name: "lodash", ecosystem: "npm" }, versions: ["4.17.20"] }],
						references: [{ url: "https://osv.dev/OSV-2024-1" }],
					},
				],
			});
		});
		const byId = details<KnowledgeDetails>(await grab(service, { source: "osv", id: "GHSA-xxxx-xxxx-xxxx" }));
		expect(requests[0]?.url).toBe("https://api.osv.dev/v1/vulns/GHSA-xxxx-xxxx-xxxx");
		expect(byId.results[0]?.keyPoints?.join(" ")).toContain("aliases: CVE-2024-9999");
		const byPackage = details<KnowledgeDetails>(
			await grab(service, { source: "osv", package: { name: "lodash", ecosystem: "npm", version: "4.17.20" } }),
		);
		const post = requests[1];
		expect(post?.url).toBe("https://api.osv.dev/v1/query");
		expect(post?.method).toBe("POST");
		expect(JSON.parse(post?.body?.toString("utf8") ?? "{}")).toEqual({
			package: { name: "lodash", ecosystem: "npm" },
			version: "4.17.20",
		});
		expect(byPackage.results[0]?.id).toBe("OSV-2024-1");
	});

	it("looks up EPSS scores and validates errors", async () => {
		const { service } = setup(async (request) => {
			if (request.url.includes("CVE-2024-3400")) {
				return responseJson({
					status: "OK",
					data: [{ cve: "CVE-2024-3400", epss: "0.9423", percentile: "0.997", date: "2024-04-12" }],
				});
			}
			return responseJson({ status: "OK", data: [] });
		});
		const result = details<KnowledgeDetails>(await grab(service, { source: "epss", id: "CVE-2024-3400" }));
		expect(result.results[0]?.summary).toContain("0.9423");
		expect(result.results[0]?.keyPoints).toContain("percentile: 0.997");
		await expect(grab(service, { source: "epss", id: "CVE-2099-0001" })).rejects.toMatchObject({
			code: "knowledge_not_found",
		});
	});
});
