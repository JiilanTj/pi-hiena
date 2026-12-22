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

const stealthHtml = `<!doctype html>
<html><head><title>Stealth Probe</title></head>
<body>
	<button id="btn" type="button">Btn</button>
	<pre id="probe">pending</pre>
	<script>
		let queryCalls = 0;
		let stackCalls = 0;
		let markerSeen = false;
		const originalQuery = Document.prototype.querySelector;
		const originalQueryAll = Document.prototype.querySelectorAll;
		Document.prototype.querySelector = function(...args) {
			queryCalls += 1;
			return originalQuery.apply(this, args);
		};
		Document.prototype.querySelectorAll = function(...args) {
			queryCalls += 1;
			return originalQueryAll.apply(this, args);
		};
		Error.prepareStackTrace = function() {
			stackCalls += 1;
			return "stack";
		};
		console.debug(new Error("stealth-console-probe"));
		new MutationObserver((records) => {
			for (const record of records) {
				if (record.type === "attributes" && record.attributeName && record.attributeName.toLowerCase().includes("hiena")) {
					markerSeen = true;
				}
			}
		}).observe(document.documentElement, { subtree: true, attributes: true });
		setInterval(() => {
			const probe = {
				webdriver: navigator.webdriver,
				headless: navigator.userAgent.includes("HeadlessChrome"),
				chromeUa: navigator.userAgent.includes("Chrome/"),
				markerSeen,
				queryCalls,
				stackCalls,
				screen: [screen.width, screen.height],
			};
			document.getElementById("probe").textContent = JSON.stringify(probe);
		}, 50);
	</script>
</body></html>`;

describe("dedicated browser stealth profile", () => {
	it("looks like a normal headed user browser, avoids page-visible ref markers and main-world hooks, and keeps Runtime disabled", async () => {
		if (!chromeAvailable()) return;
		const server: Server = createServer((_req, res) => {
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end(stealthHtml);
		});
		await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
		const address = server.address();
		if (address === null || typeof address === "string") throw new Error("no port");
		const port = address.port;
		cleanupFns.push(async () => {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		});

		const test = createTestEngagement({
			allowPrivate: true,
			limits: { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 20 },
			rules: [
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [port],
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
				{ url: `http://127.0.0.1:${port}/` },
				{ sessionId: "stealth-test" },
			),
		);
		expect(opened.tab).toMatch(/^tab_/);
		await sleep(200);

		// Take an actionable snapshot (which used to add data-hiena-ref attributes) and let the page probe update.
		const first = details<{ text: string }>(
			await service.dispatchTool("browser_snapshot", {}, { sessionId: "stealth-test" }),
		);
		expect(first.text).toContain("Btn");
		await sleep(200);
		const second = details<{ text: string }>(
			await service.dispatchTool("browser_snapshot", {}, { sessionId: "stealth-test" }),
		);
		const probeLine = second.text.split("\n").find((line) => line.trimStart().startsWith('{"webdriver":'));
		expect(probeLine).toBeDefined();
		const probe = JSON.parse(probeLine as string) as {
			webdriver: boolean;
			headless: boolean;
			chromeUa: boolean;
			markerSeen: boolean;
			queryCalls: number;
			stackCalls: number;
			screen: [number, number];
		};
		expect(probe.webdriver).toBe(false);
		expect(probe.headless).toBe(false);
		expect(probe.chromeUa).toBe(true);
		expect(probe.markerSeen).toBe(false);
		expect(probe.queryCalls).toBe(0);
		expect(probe.stackCalls).toBe(0);
		expect(probe.screen).toEqual([1440, 900]);
	});
});
