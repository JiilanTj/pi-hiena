import { existsSync } from "node:fs";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
	HienaError,
	HienaService,
	type PresentedFlowDetails,
	type PresentedFlowResult,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement, type TestEngagement } from "./support.ts";

interface WebFixture {
	server: Server;
	port: number;
	requests: Array<{ method: string; url: string; headers: IncomingMessage["headers"] }>;
	close(): Promise<void>;
}

async function startPageServer(portRef: () => number, html: () => string): Promise<WebFixture> {
	const requests: WebFixture["requests"] = [];
	const handler = (req: IncomingMessage, res: ServerResponse) => {
		requests.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers });
		const url = new URL(req.url ?? "/", "http://127.0.0.1");
		if (url.pathname === "/") {
			res.writeHead(200, {
				"content-type": "text/html; charset=utf-8",
				"set-cookie": "sid=browser-secret; Path=/; HttpOnly",
			});
			res.end(html());
			return;
		}
		if (url.pathname === "/api/cta") {
			res.writeHead(200, { "content-type": "application/json" });
			res.end('{"ok":true,"cta":"clicked"}');
			return;
		}
		if (url.pathname === "/second") {
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end("<!doctype html><html><head><title>Second</title></head><body>Second page</body></html>");
			return;
		}
		if (url.pathname === "/redirect-out") {
			res.writeHead(302, { location: `http://127.0.0.1:${portRef()}/` });
			res.end();
			return;
		}
		res.writeHead(404, { "content-type": "text/plain" });
		res.end("not found");
	};
	const server = createServer(handler);
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	return {
		server,
		port: address.port,
		requests,
		close: async () => {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

const fixtureHtml = (outPort: number) => `<!doctype html>
<html><head><title>Hiena Fixture</title></head>
<body>
	<h1>Fixture App</h1>
	<input id="name" name="name" placeholder="Your name" aria-label="Your name">
	<button id="go" type="button">Go</button>
	<select id="pick" name="pick" aria-label="Pick"><option value="a">Alpha</option><option value="b">Beta</option></select>
	<button id="hover" type="button" aria-label="Hover me">Hover</button>
	<div id="result"></div>
	<div id="hover-result"></div>
	<a id="escape" href="http://127.0.0.1:${outPort}/escape">Escape</a>
	<script>
		console.log("page loaded");
		document.getElementById("go").addEventListener("click", async () => {
			const res = await fetch("/api/cta?x=1");
			const text = await res.text();
			document.getElementById("result").textContent = text;
			console.log("fetched", text);
		});
		document.getElementById("hover").addEventListener("mouseover", () => {
			document.getElementById("hover-result").textContent = "hovered";
		});
	</script>
</body></html>`;

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

async function tool(service: HienaService, name: string, args: unknown): Promise<ToolResult> {
	return await service.dispatchTool(name, args, { toolCallId: `call-${name}`, sessionId: "browser-test" });
}

function findSnapshotRef(text: string, predicate: (line: string) => boolean): string {
	for (const line of text.split("\n")) {
		const match = /^(e\d+) /.exec(line);
		if (match !== null && predicate(line)) return match[1] as string;
	}
	throw new Error(`No snapshot ref matched. Snapshot:\n${text}`);
}

describe("dedicated Chrome browser controller", () => {
	it("opens, snapshots, clicks, types, captures traffic, replays in tab context, and blocks out-of-scope navigations", async () => {
		if (
			!existsSync("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome") &&
			process.env.HIENA_CHROME_PATH === undefined
		) {
			return;
		}
		let outPort = 0;
		const outServer = await startPageServer(
			() => 0,
			() => "<html><body>out</body></html>",
		);
		outPort = outServer.port;
		cleanupFns.push(outServer.close);
		const fixture = await startPageServer(
			() => outPort,
			() => fixtureHtml(outPort),
		);
		cleanupFns.push(fixture.close);

		const test: TestEngagement = createTestEngagement({
			allowPrivate: true,
			limits: { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 20 },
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
		});
		const service = new HienaService({ paths: test.paths, headless: true });
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});

		const base = `http://127.0.0.1:${fixture.port}`;
		const opened = details<{ tab: string; url: string; title: string }>(
			await tool(service, "browser_open", { url: `${base}/` }),
		);
		expect(opened.url).toBe(`${base}/`);
		expect(opened.title).toBe("Hiena Fixture");
		const tab = opened.tab;
		await tool(service, "browser_wait", { for: { kind: "network_idle", idleMs: 100 }, timeoutMs: 5000 });

		// Console capture is opt-in for stealth; enabling it then reloading collects console messages.
		const consoleFirst = details<{ captureEnabled: boolean; enabledNow: boolean }>(
			await tool(service, "browser_console", {}),
		);
		expect(consoleFirst.captureEnabled).toBe(true);
		expect(consoleFirst.enabledNow).toBe(true);
		await tool(service, "browser_history", { action: "reload" });
		await tool(service, "browser_wait", { for: { kind: "load" }, timeoutMs: 5000 });

		const tabs = details<{ tabs: Array<{ tab: string; url: string; active: boolean }> }>(
			await tool(service, "browser_tabs", {}),
		);
		expect(tabs.tabs).toEqual([{ tab, url: `${base}/`, title: "Hiena Fixture", active: true }]);

		const snapshot = details<{
			snapshotId: string;
			text: string;
			refCount: number;
			truncated: boolean;
			url: string;
			title: string;
		}>(await tool(service, "browser_snapshot", {}));
		expect(snapshot.refCount).toBeGreaterThanOrEqual(5);
		expect(snapshot.text).toContain("Fixture App");
		expect(snapshot.url).toBe(`${base}/`);
		expect(snapshot.title).toBe("Hiena Fixture");
		expect(findSnapshotRef(snapshot.text, (line) => line.includes("input") && line.includes("Your name"))).toMatch(
			/^e\d+$/,
		);
		expect(findSnapshotRef(snapshot.text, (line) => line.includes("button") && line.includes("Go"))).toMatch(
			/^e\d+$/,
		);
		const selectRef = findSnapshotRef(snapshot.text, (line) => line.includes("select") && line.includes("Pick"));
		const hoverRef = findSnapshotRef(snapshot.text, (line) => line.includes("button") && line.includes("Hover me"));

		const selected = details<{ value: string; label: string }>(
			await tool(service, "browser_select", { ref: selectRef, label: "Beta" }),
		);
		expect(selected).toMatchObject({ value: "b", label: "Beta" });
		await tool(service, "browser_hover", { ref: hoverRef });
		const hovered = details<{ text: string }>(await tool(service, "browser_snapshot", { view: "text" }));
		expect(hovered.text).toContain("hovered");

		// Text snapshot drops refs; take a fresh actionable snapshot for the remaining actions.
		const snapshot2 = details<{ text: string }>(await tool(service, "browser_snapshot", {}));
		const inputRef2 = findSnapshotRef(snapshot2.text, (line) => line.includes("input") && line.includes("Your name"));
		const buttonRef2 = findSnapshotRef(snapshot2.text, (line) => line.includes("button") && line.includes("Go"));
		const escapeRef2 = findSnapshotRef(snapshot2.text, (line) => line.includes("href") && line.includes("Escape"));

		await tool(service, "browser_type", { ref: inputRef2, text: "Hiena" });
		await tool(service, "browser_click", { ref: buttonRef2, clickCount: 1 });
		await tool(service, "browser_wait", { for: { kind: "network_idle", idleMs: 100 }, timeoutMs: 5000 });
		const consoleResult = details<{ entries: Array<{ level: string; text: string }> }>(
			await tool(service, "browser_console", {}),
		);
		const consoleText = consoleResult.entries.map((entry) => entry.text).join("\n");
		expect(consoleText).toContain("page loaded");
		expect(consoleText).toContain("fetched");
		expect(
			fixture.requests.some(
				(request) => request.url.startsWith("/api/cta") && request.headers.cookie?.includes("sid=browser-secret"),
			),
		).toBe(true);

		const flows = details<{ items: Array<{ id: string; url: string; status: number | null; source: string }> }>(
			await tool(service, "flow_search", { filter: { source: "browser", urlText: "/api/cta" } }),
		);
		expect(flows.items.length).toBeGreaterThanOrEqual(1);
		const ctaFlow = flows.items[0];
		expect(ctaFlow?.status).toBe(200);
		const flowDetails = details<PresentedFlowDetails>(
			await tool(service, "flow_get", { flowId: ctaFlow?.id as string }),
		);
		expect(flowDetails.request.method).toBe("GET");
		expect(JSON.stringify(flowDetails)).not.toContain("browser-secret");
		const rawFlow = test.engagement.store.getFlow(ctaFlow?.id as string);
		expect(
			rawFlow?.request.headers.some(
				([name, value]) => name.toLowerCase() === "cookie" && value.includes("browser-secret"),
			),
		).toBe(true);

		const screenshot = await tool(service, "browser_screenshot", { scope: "viewport" });
		const image = screenshot.content.find((part) => part.type === "image");
		expect(image).toBeDefined();
		const shotDetails = details<{ artifactHash: string; width: number; height: number }>(screenshot);
		expect(shotDetails.artifactHash).toMatch(/^sha256:/);
		expect(shotDetails.width).toBeGreaterThan(0);
		expect(shotDetails.height).toBeGreaterThan(0);
		expect(test.engagement.store.artifactExists(shotDetails.artifactHash)).toBe(true);

		// Browser-auth http_send uses the tab's live cookie without exposing it.
		const browserAuth = details<PresentedFlowResult>(
			await tool(service, "http_send", {
				method: "GET",
				url: `${base}/api/cta?via=http_send`,
				auth: { kind: "browser", tab },
			}),
		);
		expect(browserAuth.response?.status).toBe(200);
		const lastAfterAuth = fixture.requests.at(-1);
		expect(lastAfterAuth?.url).toBe("/api/cta?via=http_send");
		expect(lastAfterAuth?.headers.cookie).toContain("sid=browser-secret");
		expect(JSON.stringify(browserAuth)).not.toContain("browser-secret");

		// Tab-context replay of a captured flow uses the tab's cookies and records parent linkage.
		const replay = details<PresentedFlowResult>(
			await tool(service, "flow_replay", {
				flowId: browserAuth.flowId,
				transport: "tab",
				tab,
				overrides: { headers: { set: [["X-Tab", "1"]] } },
			}),
		);
		expect(replay.response?.status).toBe(200);
		const lastAfterReplay = fixture.requests.at(-1);
		expect(lastAfterReplay?.headers["x-tab"]).toBe("1");
		expect(lastAfterReplay?.headers.cookie).toContain("sid=browser-secret");
		expect(test.engagement.store.getFlow(replay.flowId)?.parentFlowId).toBe(browserAuth.flowId);

		// Out-of-scope click navigation is blocked by the Fetch guard.
		const outBefore = outServer.requests.length;
		const clickDenied = await tool(service, "browser_click", { ref: escapeRef2 }).catch((error: unknown) => error);
		expect(clickDenied).toBeInstanceOf(HienaError);
		if (clickDenied instanceof HienaError) {
			expect(clickDenied.code).toBe("scope_denied");
		}
		expect(outServer.requests.length).toBe(outBefore);

		// Out-of-scope prechecked navigation is denied before Chrome navigates.
		const directDenied = await tool(service, "browser_navigate", {
			url: `http://127.0.0.1:${outPort}/`,
		}).catch((error: unknown) => error);
		expect(directDenied).toBeInstanceOf(HienaError);
		if (directDenied instanceof HienaError) {
			expect(directDenied.code).toBe("scope_denied");
			expect(directDenied.details?.reason).toBe("port_not_allowed");
		}

		// A redirect to an out-of-scope port is blocked by the guard during navigation.
		const redirectDenied = await tool(service, "browser_navigate", {
			url: `${base}/redirect-out`,
		}).catch((error: unknown) => error);
		expect(redirectDenied).toBeInstanceOf(HienaError);
		if (redirectDenied instanceof HienaError) {
			expect(redirectDenied.code).toBe("scope_denied");
			expect(redirectDenied.details?.reason).toBe("redirect_blocked");
		}
		expect(outServer.requests.length).toBe(outBefore);

		// Stale refs fail cleanly after navigation.
		await tool(service, "browser_navigate", { tab, url: `${base}/` });
		const stale = await tool(service, "browser_click", { tab, ref: inputRef2 }).catch((error: unknown) => error);
		expect(stale).toBeInstanceOf(HienaError);
		if (stale instanceof HienaError) expect(stale.code).toBe("ref_stale");

		// History back/forward and reload work and stay on scope-checked navigations.
		await tool(service, "browser_navigate", { url: `${base}/second` });
		const back = details<{ url: string; moved: boolean }>(await tool(service, "browser_history", { action: "back" }));
		expect(back).toMatchObject({ url: `${base}/`, moved: true });
		const forward = details<{ url: string; moved: boolean }>(
			await tool(service, "browser_history", { action: "forward" }),
		);
		expect(forward).toMatchObject({ url: `${base}/second`, moved: true });
		const reload = details<{ url: string; title: string }>(
			await tool(service, "browser_history", { action: "reload" }),
		);
		expect(reload.title).toBe("Second");

		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "browser_tab_opened")).toBe(true);
		expect(audit.some((event) => event.action === "scope_denied" && event.detail?.tool === "browser_click")).toBe(
			true,
		);
		expect(audit.some((event) => event.action === "scope_denied" && event.detail?.tool === "browser_navigate")).toBe(
			true,
		);
	});
});
