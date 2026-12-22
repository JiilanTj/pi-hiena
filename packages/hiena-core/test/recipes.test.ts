import { readFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { InlineCodemodeSandbox, loadQuickJSWasm } from "@earendil-works/pi-codemode";
import { afterEach, describe, expect, it } from "vitest";
import { HienaService, type ToolResult } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function startFixture(): Promise<{ port: number; close(): Promise<void> }> {
	const server: Server = createServer((req, res) => {
		const url = new URL(req.url ?? "/", "http://127.0.0.1");
		if (url.pathname === "/page") {
			res.writeHead(200, { "content-type": "text/html" });
			res.end('<a href="/api/items">items</a><script>fetch("/api/users");</script>');
			return;
		}
		if (url.pathname === "/api/users") {
			res.writeHead(200, { "content-type": "application/json" });
			res.end('{"users":[]}');
			return;
		}
		if (url.pathname === "/api/items") {
			res.writeHead(200, { "content-type": "application/json" });
			res.end('{"items":[]}');
			return;
		}
		res.writeHead(200, { "content-type": "application/json" });
		res.end(JSON.stringify({ ok: true, url: req.url }));
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("fixture server has no port");
	return {
		port: address.port,
		close: async () => {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

function recipeBlocks(): string[] {
	const markdown = readFileSync(new URL("../../../docs/hiena/recipes.md", import.meta.url), "utf8");
	const blocks: string[] = [];
	for (const match of markdown.matchAll(/```js\r?\n([\s\S]*?)```/g)) {
		const code = match[1];
		if (code !== undefined) blocks.push(code);
	}
	return blocks;
}

describe("documented code mode recipes", () => {
	it("runs offline against a local fixture server through the codemode sandbox", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const test = createTestEngagement({
			rules: [
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [fixture.port],
					paths: ["/"],
					methods: ["GET"],
				},
			],
			allowPrivate: true,
			limits: { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 4 },
		});
		const service = new HienaService({ paths: test.paths });
		const recorders = ["flow_search", "recon_endpoints", "http_send", "fuzz_batch"] as const;
		const sandbox = new InlineCodemodeSandbox({
			wasm: loadQuickJSWasm(),
			interruptBudget: 10_000_000,
			timeoutMs: 15_000,
			tools: recorders.map((name) => ({
				name,
				execute: async (args: unknown): Promise<unknown> => {
					const result: ToolResult = await service.dispatchTool(name, args ?? {});
					return result.details;
				},
			})),
		});
		cleanupFns.push(async () => {
			await sandbox.close();
			await service.close();
			test.cleanup();
		});
		const base = `http://127.0.0.1:${fixture.port}`;
		await service.dispatchTool("http_send", { method: "GET", url: `${base}/page` });
		await service.dispatchTool("http_send", { method: "GET", url: `${base}/echo` });
		await service.handleControl("payload_add", { name: "fuzz-demo", items: ["alpha", "beta", "gamma"] });

		const blocks = recipeBlocks();
		expect(blocks).toHaveLength(2);
		const reconOutcome = await sandbox.execute(blocks[0] as string);
		expect(reconOutcome.ok).toBe(true);
		if (reconOutcome.ok) {
			expect(reconOutcome.value).toMatchObject({
				candidate: `${base}/api/items`,
				status: 200,
			});
		}
		const fuzzOutcome = await sandbox.execute(blocks[1] as string);
		expect(fuzzOutcome.ok).toBe(true);
		if (fuzzOutcome.ok) {
			expect(fuzzOutcome.value).toEqual({
				selected: 3,
				attempted: 3,
				statuses: [200, 200, 200],
			});
		}
		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "fuzz_batch")).toBe(true);
		expect(
			audit.some((event) => event.action === "recon_endpoints" || event.detail?.tool === "recon_endpoints"),
		).toBe(true);
	});
});
