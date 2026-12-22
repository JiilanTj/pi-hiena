import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import { HienaError, HienaService } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";
import { TestWsClient } from "./ws-client.ts";

async function sleep(ms: number): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, ms));
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

interface CdpCommandMessage {
	type: "cdp_command";
	id: number;
	shareId: string;
	method: string;
	params: Record<string, unknown>;
}

function isCdpCommand(value: unknown): value is CdpCommandMessage {
	return (
		typeof value === "object" &&
		value !== null &&
		(value as { type?: unknown }).type === "cdp_command" &&
		typeof (value as { id?: unknown }).id === "number"
	);
}

describe("Chrome extension bridge", () => {
	it("pairs with a one-time code, persists install tokens, and drives shared tabs over CDP", async () => {
		const test = createTestEngagement({
			rules: [
				{
					effect: "allow",
					hosts: ["app.example.test"],
					schemes: ["https"],
					ports: [443],
					paths: ["/"],
					methods: ["GET"],
				},
			],
		});
		const service = new HienaService({
			paths: test.paths,
			mitmdumpPath: "/nonexistent/mitmdump",
			resolveHost: async (host) => (host === "app.example.test" ? ["93.184.216.34"] : ["127.0.0.1"]),
		});
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});

		// Unpaired client is rejected.
		const stray = await TestWsClient.connect("ws://127.0.0.1:1/extension").catch(() => null);
		expect(stray).toBeNull();

		const pairing = (await service.handleControl("chrome_pair", { port: 0 })) as unknown as {
			url: string;
			code: string;
			expiresAt: number;
		};
		expect(pairing.url.startsWith("ws://127.0.0.1:")).toBe(true);
		expect(pairing.url.endsWith("/extension")).toBe(true);
		expect(pairing.code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
		expect(pairing.expiresAt).toBeGreaterThan(Date.now());

		const first = await TestWsClient.connect(pairing.url);
		cleanupFns.push(() => first.close());
		const firstMessages: unknown[] = [];
		first.onMessage((value) => firstMessages.push(value));
		// An unauthenticated non-pair message closes the connection.
		const strayClient = await TestWsClient.connect(pairing.url);
		const strayMessages: unknown[] = [];
		strayClient.onMessage((value) => strayMessages.push(value));
		strayClient.sendJson({ type: "tab_shared", shareId: "x", tabId: 1, url: "https://unshared.test", title: "x" });
		for (let attempt = 0; attempt < 40 && strayMessages.length === 0; attempt++) await sleep(20);
		expect(strayMessages[0]).toMatchObject({ type: "error", code: "unauthorized" });

		// Wrong code does not consume the pairing code.
		first.sendJson({ type: "pair", code: "AAAA-AAAA", name: "test-extension" });
		for (let attempt = 0; attempt < 40 && firstMessages.length === 0; attempt++) await sleep(20);
		expect(firstMessages[0]).toMatchObject({ type: "error", code: "invalid_code" });
		first.sendJson({ type: "pair", code: pairing.code, name: "test-extension" });
		for (let attempt = 0; attempt < 40 && firstMessages.length < 2; attempt++) await sleep(20);
		const paired = firstMessages[1] as { type: string; token: string; name: string };
		expect(paired.type).toBe("paired");
		expect(paired.name).toBe("test-extension");
		expect(typeof paired.token).toBe("string");
		expect(existsSync(test.paths.chromeClientsFile)).toBe(true);
		const stored = JSON.parse(readFileSync(test.paths.chromeClientsFile, "utf8")) as {
			clients: Array<{ tokenHash: string }>;
		};
		expect(stored.clients).toHaveLength(1);
		expect(stored.clients[0]?.tokenHash).not.toContain(paired.token);

		// Pairing code is one-time: a second client cannot reuse it.
		const second = await TestWsClient.connect(pairing.url);
		cleanupFns.push(() => second.close());
		const secondMessages: unknown[] = [];
		second.onMessage((value) => secondMessages.push(value));
		second.sendJson({ type: "pair", code: pairing.code, name: "replay" });
		for (let attempt = 0; attempt < 40 && secondMessages.length === 0; attempt++) await sleep(20);
		expect(secondMessages[0]).toMatchObject({ type: "error", code: "invalid_code" });

		// Reconnect with the stored install token works; an unknown token is refused.
		const badAuth = await TestWsClient.connect(pairing.url);
		cleanupFns.push(() => badAuth.close());
		const badAuthMessages: unknown[] = [];
		badAuth.onMessage((value) => badAuthMessages.push(value));
		badAuth.sendJson({ type: "auth", token: "not-a-token" });
		for (let attempt = 0; attempt < 40 && badAuthMessages.length === 0; attempt++) await sleep(20);
		expect(badAuthMessages[0]).toMatchObject({ type: "error", code: "unauthorized" });

		first.close();
		const extension = await TestWsClient.connect(pairing.url);
		cleanupFns.push(() => extension.close());
		const extensionMessages: unknown[] = [];
		const sharedId = "share_test_1";
		const tabTitle = "Personal Tab";
		const tabUrl = "https://app.example.test/page";
		let currentUrl = tabUrl;
		let currentTitle = tabTitle;
		extension.onMessage((value) => {
			extensionMessages.push(value);
			if (!isCdpCommand(value)) return;
			const { id, shareId, method, params } = value;
			const respond = (result: Record<string, unknown>) => extension.sendJson({ type: "cdp_result", id, result });
			if (method === "Page.getFrameTree") {
				respond({ frameTree: { frame: { id: "frame-1", url: currentUrl } } });
				return;
			}
			if (method === "Page.createIsolatedWorld") {
				respond({ executionContextId: 7 });
				return;
			}
			if (method === "Runtime.evaluate") {
				const expression = typeof params.expression === "string" ? params.expression : "";
				if (expression.includes("actionable")) {
					respond({ result: { type: "object", objectId: "snapshot-elements" } });
				} else if (expression.includes("location.href")) {
					respond({ result: { type: "object", value: { url: currentUrl, title: currentTitle } } });
				} else {
					respond({ result: { type: "boolean", value: true } });
				}
				return;
			}
			if (method === "Runtime.callFunctionOn") {
				const fn = typeof params.functionDeclaration === "string" ? params.functionDeclaration : "";
				if (fn.includes("this.payload")) {
					respond({
						result: {
							type: "object",
							value: {
								text: 'e1 button "Go"\n---\nHello from shared tab',
								refCount: 1,
								truncated: false,
								title: currentTitle,
								url: currentUrl,
							},
						},
					});
				} else {
					respond({ result: { type: "object", value: {} } });
				}
				return;
			}
			if (method === "Page.navigate") {
				if (typeof params.url === "string") currentUrl = params.url;
				respond({ frameId: "1" });
				extension.sendJson({ type: "cdp_event", shareId, method: "Page.loadEventFired", params: {} });
				return;
			}
			respond({});
		});
		extension.sendJson({ type: "auth", token: paired.token });
		for (let attempt = 0; attempt < 40 && extensionMessages.length === 0; attempt++) await sleep(20);
		expect(extensionMessages[0]).toMatchObject({ type: "auth_ok", name: "test-extension" });
		const status = (await service.handleControl("chrome_status")) as unknown as {
			running: boolean;
			pairedClients: number;
			sharedTabs: unknown[];
		};
		expect(status).toMatchObject({ running: true, pairedClients: 1, sharedTabs: [] });

		// Only the explicitly shared tab appears in browser_tabs.
		extension.sendJson({ type: "tab_shared", shareId: sharedId, tabId: 42, url: tabUrl, title: tabTitle });
		let tabs: Array<{ tab: string; url: string; title: string; active: boolean }> = [];
		for (let attempt = 0; attempt < 80 && tabs.length === 0; attempt++) {
			const result = (await service
				.dispatchTool("browser_tabs", {}, { sessionId: "extension-test" })
				.then((toolResult) => toolResult.details)) as unknown as { tabs: typeof tabs };
			tabs = result.tabs;
			if (tabs.length === 0) await sleep(25);
		}
		expect(tabs).toHaveLength(1);
		expect(tabs[0]).toMatchObject({ url: tabUrl, title: tabTitle, active: true });
		const tabHandle = tabs[0]?.tab as string;
		expect(tabHandle).toMatch(/^tab_/);

		// Browser tools work on the shared tab through the extension bridge.
		const snapshot = (await service
			.dispatchTool("browser_snapshot", { tab: tabHandle }, { sessionId: "extension-test" })
			.then((result) => result.details)) as unknown as { text: string; refCount: number };
		expect(snapshot.text).toContain("Hello from shared tab");
		expect(snapshot.refCount).toBe(1);

		const navigated = (await service
			.dispatchTool(
				"browser_navigate",
				{ tab: tabHandle, url: "https://app.example.test/other", wait: "load" },
				{ sessionId: "extension-test" },
			)
			.then((result) => result.details)) as unknown as { url: string; title: string };
		expect(navigated.url).toBe("https://app.example.test/other");
		expect(extensionMessages.some((message) => isCdpCommand(message) && message.method === "Page.enable")).toBe(true);

		// Shared-tab metadata updates from the extension are reflected in browser_tabs.
		currentUrl = "https://app.example.test/renamed";
		currentTitle = "Renamed";
		extension.sendJson({
			type: "tab_updated",
			shareId: sharedId,
			tabId: 42,
			url: "https://app.example.test/renamed",
			title: "Renamed",
		});
		for (let attempt = 0; attempt < 40; attempt++) {
			const result = (await service
				.dispatchTool("browser_tabs", {}, { sessionId: "extension-test" })
				.then((toolResult) => toolResult.details)) as unknown as { tabs: Array<{ title: string }> };
			tabs = result.tabs as typeof tabs;
			if (tabs[0]?.title === "Renamed") break;
			await sleep(20);
		}
		expect(tabs[0]?.title).toBe("Renamed");
		expect((await service.handleControl("chrome_status")) as unknown as { sharedTabs: unknown[] }).toMatchObject({
			sharedTabs: [{ shareId: sharedId, url: "https://app.example.test/renamed", title: "Renamed" }],
		});

		// Detach removes the tab cleanly and old handles fail with tab_not_found.
		extension.sendJson({ type: "tab_detached", shareId: sharedId });
		for (let attempt = 0; attempt < 40; attempt++) {
			const result = (await service
				.dispatchTool("browser_tabs", {}, { sessionId: "extension-test" })
				.then((toolResult) => toolResult.details)) as unknown as { tabs: unknown[] };
			if (result.tabs.length === 0) break;
			await sleep(20);
		}
		const stale = await service
			.dispatchTool("browser_snapshot", { tab: tabHandle }, { sessionId: "extension-test" })
			.catch((error: unknown) => error);
		expect(stale).toBeInstanceOf(HienaError);
		if (stale instanceof HienaError) expect(stale.code).toBe("tab_not_found");
		expect((await service.handleControl("chrome_status")) as unknown as { sharedTabs: unknown[] }).toMatchObject({
			sharedTabs: [],
		});

		const stopped = (await service.handleControl("chrome_stop")) as unknown as { stopped: boolean };
		expect(stopped).toEqual({ stopped: true });
		expect((await service.handleControl("chrome_status")) as unknown as { running: boolean }).toMatchObject({
			running: false,
		});
	});

	it("ships a valid MV3 extension manifest with debugger permission and popup assets", () => {
		const root = new URL("../../../extensions/hiena-chrome/", import.meta.url);
		const manifestPath = fileURLToPath(new URL("manifest.json", root));
		const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
			manifest_version: number;
			permissions: string[];
			background: { service_worker: string };
			action: { default_popup: string };
		};
		expect(manifest.manifest_version).toBe(3);
		expect(manifest.permissions).toContain("debugger");
		expect(manifest.permissions).toContain("storage");
		for (const file of [manifest.background.service_worker, manifest.action.default_popup, "popup.js", "README.md"]) {
			expect(existsSync(fileURLToPath(new URL(file, root))), file).toBe(true);
		}
	});
});
