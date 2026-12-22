import { afterEach, describe, expect, it } from "vitest";
import { extractEndpoints, HienaError, HienaService, recordExchange, type ToolResult } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function addResponseFlow(
	test: ReturnType<typeof createTestEngagement>,
	input: { url: string; mime: string; body: string; status?: number },
): Promise<string> {
	const flow = await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: "http",
			startedAt: Date.now(),
			durationMs: 1,
			scopeRevision: test.engagement.currentScope().revision,
			request: { method: "GET", url: input.url, headers: [] },
			response: {
				status: input.status ?? 200,
				mime: input.mime,
				headers: [],
				body: Buffer.from(input.body),
			},
		},
		1024,
	);
	return flow.id;
}

function inScopeAll(): (url: string) => boolean {
	return () => true;
}

describe("recon endpoint extractor", () => {
	it("extracts, decodes, resolves, deduplicates, and sorts candidates from HTML, JS, and JSON", () => {
		const html = `<a href="/api/users?page=1&amp;sort=asc">users</a>
			<script src="/static/app.js"></script>
			<form action="https://app.example.test/login"></form>
			<a href="login">relative</a>
			<a href="#fragment">frag</a>
			<a href="mailto:test@example.test">mail</a>
			<script>fetch("/api/data\\/v1"); var u = "https:\\/\\/app.example.test\\/api\\/items";</script>
			<img src="data:image/png;base64,AAAA">`;
		const js = `const a = "/api/v1/users"; const b = 'https://app.example.test/api/v2'; const c = "\\u002fapi\\u002funicode"; const d = "not-a-path"; const e = "http://deny.example.test/secret";`;
		const json = JSON.stringify({
			url: "/api/users?page=1&sort=asc",
			nested: { next: "https://app.example.test/api/next" },
			items: ["/api/items/1", "plain text"],
		});
		const flows = [
			{ id: "flw_html", requestUrl: "https://app.example.test/page", mime: "text/html", bytes: Buffer.from(html) },
			{
				id: "flw_js",
				requestUrl: "https://app.example.test/static/app.js",
				mime: "application/javascript",
				bytes: Buffer.from(js),
			},
			{
				id: "flw_json",
				requestUrl: "https://app.example.test/data",
				mime: "application/json",
				bytes: Buffer.from(json),
			},
		];
		const first = extractEndpoints(flows, { candidateLimit: 100, isInScope: inScopeAll() });
		const second = extractEndpoints(flows, { candidateLimit: 100, isInScope: inScopeAll() });
		expect(second).toEqual(first);
		expect(first.truncated).toBe(false);
		const urls = first.candidates.map((candidate) => candidate.url);
		expect(urls).toEqual([...urls].sort());
		expect(urls).toContain("https://app.example.test/api/users?page=1&sort=asc");
		expect(urls).toContain("https://app.example.test/static/app.js");
		expect(urls).toContain("https://app.example.test/login");
		expect(urls).toContain("https://app.example.test/api/data/v1");
		expect(urls).toContain("https://app.example.test/api/items");
		expect(urls).toContain("https://app.example.test/api/v1/users");
		expect(urls).toContain("https://app.example.test/api/v2");
		expect(urls).toContain("https://app.example.test/api/unicode");
		expect(urls).toContain("https://app.example.test/api/next");
		expect(urls).toContain("https://app.example.test/api/items/1");
		expect(urls).toContain("http://deny.example.test/secret");
		expect(urls).not.toContain("https://app.example.test/page/not-a-path");
		expect(first.candidates.find((candidate) => candidate.url.includes("mailto"))).toBeUndefined();
		const grouped = first.candidates.find((candidate) => candidate.url.endsWith("/api/users?page=1&sort=asc"));
		expect(grouped?.sourceFlows).toEqual(["flw_html", "flw_json"]);
		expect(grouped?.host).toBe("app.example.test");
		expect(grouped?.path).toBe("/api/users?page=1&sort=asc");
	});

	it("marks rule-level scope with GET, blocks literal private addresses, applies limit, and reports truncation", () => {
		const flows = [
			{
				id: "flw_1",
				requestUrl: "https://app.example.test/",
				mime: "application/json",
				bytes: Buffer.from(
					JSON.stringify({
						a: "https://app.example.test/api/ok",
						b: "http://app.example.test/api/http-denied",
						c: "https://deny.example.test/api/blocked",
						d: "http://127.0.0.1/private",
						e: "https://app.example.test/api/second",
					}),
				),
			},
		];
		const result = extractEndpoints(flows, {
			candidateLimit: 10,
			isInScope: (url) => {
				const normalized = new URL(url);
				if (normalized.hostname === "127.0.0.1") return false;
				if (normalized.hostname === "deny.example.test") return false;
				return (
					normalized.protocol === "https:" &&
					normalized.hostname === "app.example.test" &&
					normalized.pathname.startsWith("/api")
				);
			},
		});
		expect(result.truncated).toBe(false);
		const byUrl = new Map(result.candidates.map((candidate) => [candidate.url, candidate.inScope]));
		expect(byUrl.get("https://app.example.test/api/ok")).toBe(true);
		expect(byUrl.get("https://app.example.test/api/second")).toBe(true);
		expect(byUrl.get("http://app.example.test/api/http-denied")).toBe(false);
		expect(byUrl.get("https://deny.example.test/api/blocked")).toBe(false);
		expect(byUrl.get("http://127.0.0.1/private")).toBe(false);

		const limited = extractEndpoints(flows, { candidateLimit: 1, isInScope: inScopeAll() });
		expect(limited.candidates).toHaveLength(1);
		expect(limited.truncated).toBe(true);

		const bigBody = Buffer.from(`const x = "/api/early";${" ".repeat(300 * 1024)}const y = "/api/late";`);
		const capped = extractEndpoints(
			[{ id: "flw_big", requestUrl: "https://app.example.test/", mime: "application/javascript", bytes: bigBody }],
			{
				candidateLimit: 10,
				isInScope: inScopeAll(),
			},
		);
		expect(capped.truncated).toBe(true);
		expect(capped.candidates.map((candidate) => candidate.url)).toContain("https://app.example.test/api/early");
		expect(capped.candidates.map((candidate) => candidate.url)).not.toContain("https://app.example.test/api/late");
	});

	it("skips malformed JSON and falls back to text scanning without throwing", () => {
		const bad = `{"url": "/api/one", broken`;
		const result = extractEndpoints(
			[
				{
					id: "flw_bad",
					requestUrl: "https://app.example.test/",
					mime: "application/json",
					bytes: Buffer.from(bad),
				},
			],
			{ candidateLimit: 10, isInScope: inScopeAll() },
		);
		expect(result.candidates.map((candidate) => candidate.url)).toContain("https://app.example.test/api/one");
	});
});

describe("recon_endpoints tool", () => {
	it("reads stored flows, marks scope with the rule engine, honors flowIds and limit, and does no DNS or network", async () => {
		const test = createTestEngagement({
			rules: [
				{ effect: "allow", hosts: ["app.example.test"], schemes: ["https"], paths: ["/api"], methods: ["GET"] },
				{ effect: "deny", hosts: ["deny.example.test"] },
			],
		});
		const service = new HienaService({
			paths: test.paths,
			resolveHost: async () => {
				throw new Error("recon must not resolve DNS");
			},
		});
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});
		const htmlId = await addResponseFlow(test, {
			url: "https://app.example.test/page",
			mime: "text/html",
			body: '<a href="/api/users">users</a><script>fetch("https://deny.example.test/secret")</script>',
		});
		const otherId = await addResponseFlow(test, {
			url: "https://app.example.test/other",
			mime: "application/json",
			body: JSON.stringify({ next: "/api/next" }),
		});
		expect(test.engagement.store.searchFlows({}, 50).items).toHaveLength(2);

		const all = details<{ candidates: Array<{ url: string; inScope: boolean }>; truncated: boolean }>(
			await service.dispatchTool("recon_endpoints", {}),
		);
		expect(all.truncated).toBe(false);
		const byUrl = new Map(all.candidates.map((candidate) => [candidate.url, candidate.inScope]));
		expect(byUrl.get("https://app.example.test/api/users")).toBe(true);
		expect(byUrl.get("https://app.example.test/api/next")).toBe(true);
		expect(byUrl.get("https://app.example.test/secret")).toBeUndefined();
		expect(byUrl.get("https://deny.example.test/secret")).toBe(false);
		expect(all.candidates.map((candidate) => candidate.url)).toEqual(
			[...all.candidates.map((candidate) => candidate.url)].sort(),
		);

		const explicit = details<{ candidates: Array<{ url: string }> }>(
			await service.dispatchTool("recon_endpoints", { flowIds: [htmlId], limit: 1 }),
		);
		expect(explicit.candidates.every((candidate) => candidate.url.includes("app.example.test"))).toBe(true);
		expect(explicit.candidates).toHaveLength(1);

		await expect(service.dispatchTool("recon_endpoints", { flowIds: ["flw_missing"] })).rejects.toMatchObject({
			code: "flow_not_found",
		});
		await expect(service.dispatchTool("recon_endpoints", { flowIds: otherId, bogus: true })).rejects.toBeInstanceOf(
			HienaError,
		);
	});
});
