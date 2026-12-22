import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { HienaService, type ToolResult } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

function chromeAvailable(): boolean {
	return (
		existsSync("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome") ||
		process.env.HIENA_CHROME_PATH !== undefined
	);
}

async function sleep(ms: number): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, ms));
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function listen(server: Server): Promise<number> {
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	return address.port;
}

function closeServer(server: Server): () => Promise<void> {
	return async () => {
		await new Promise<void>((resolve) => server.close(() => resolve()));
	};
}

describe("browser subresource policy", () => {
	it("lets out-of-scope subresources through in observe mode and blocks them in block_outside mode", async () => {
		if (!chromeAvailable()) return;
		const outRequests: string[] = [];
		const outServer = createServer((req, res) => {
			outRequests.push(req.url ?? "/");
			res.writeHead(200, { "content-type": "application/json", "access-control-allow-origin": "*" });
			res.end('{"out":true}');
		});
		const outPort = await listen(outServer);
		cleanupFns.push(closeServer(outServer));
		const pageServer = createServer((req, res) => {
			const label = new URL(req.url ?? "/", "http://x").searchParams.get("label") ?? "observe";
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end(`<!doctype html><html><head><title>Sub ${label}</title></head><body>
				<script>
					fetch("http://127.0.0.1:${outPort}/sub?label=${label}")
						.then((r) => r.text())
						.then((t) => console.log("ok", t))
						.catch((e) => console.log("failed", String(e)));
				</script>
			</body></html>`);
		});
		const pagePort = await listen(pageServer);
		cleanupFns.push(closeServer(pageServer));

		const test = createTestEngagement({
			allowPrivate: true,
			limits: { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 20 },
			rules: [
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [pagePort],
					paths: ["/"],
					methods: ["GET"],
				},
			],
		});
		const service = new HienaService({ paths: test.paths, headless: true });
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});

		const opened = details<{ tab: string }>(
			await service.dispatchTool(
				"browser_open",
				{ url: `http://127.0.0.1:${pagePort}/?label=observe` },
				{ sessionId: "sub-test" },
			),
		);
		const tab = opened.tab;
		for (let attempt = 0; attempt < 60 && !outRequests.some((url) => url.includes("label=observe")); attempt++) {
			await sleep(50);
		}
		expect(outRequests.some((url) => url.includes("label=observe"))).toBe(true);

		const current = test.engagement.currentScope().policy;
		test.engagement.commitScope(
			{ ...current, browser: { ...current.browser, subresourcePolicy: "block_outside" } },
			"block subresources",
		);
		const before = outRequests.length;
		await service.dispatchTool(
			"browser_navigate",
			{ tab, url: `http://127.0.0.1:${pagePort}/?label=blocked` },
			{ sessionId: "sub-test" },
		);
		await service.dispatchTool(
			"browser_wait",
			{ tab, for: { kind: "network_idle", idleMs: 100 }, timeoutMs: 5000 },
			{ sessionId: "sub-test" },
		);
		await sleep(150);
		expect(outRequests.length).toBe(before);
		expect(outRequests.some((url) => url.includes("label=blocked"))).toBe(false);
		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.action === "browser_subresource_blocked" &&
					typeof event.detail?.url === "string" &&
					event.detail.url.includes("label=blocked"),
			),
		).toBe(true);
	});
});
