import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { connect } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import {
	findMitmdump,
	HienaError,
	HienaService,
	type ProxyManagerStatus,
	proxySocketFile,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement, type TestEngagement } from "./support.ts";
import { startWsFixture } from "./ws-fixture.ts";

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

async function sleep(ms: number): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, ms));
}

async function freePort(): Promise<number> {
	const server = createServer();
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	const port = address.port;
	await new Promise<void>((resolve) => server.close(() => resolve()));
	return port;
}

async function listen(server: Server): Promise<number> {
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	return address.port;
}

function closeServer(server: Server): () => Promise<void> {
	return async () => {
		server.closeAllConnections();
		await new Promise<void>((resolve) => server.close(() => resolve()));
	};
}

function chromeAvailable(): boolean {
	return (
		existsSync("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome") ||
		process.env.HIENA_CHROME_PATH !== undefined
	);
}

const mitmdumpPath = process.env.HIENA_MITMDUMP_PATH ?? findMitmdump();
const canRunProxy = mitmdumpPath !== null && existsSync(mitmdumpPath);

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

describe.skipIf(!canRunProxy || !chromeAvailable())("mitmproxy sidecar", () => {
	it("starts loopback-only, captures browser HTTP/WS traffic, ingests stats/flows, survives a crash, and handles CA commands", async () => {
		const wsFixture = await startWsFixture();
		cleanupFns.push(wsFixture.close);
		const pageServer = createServer((req, res) => {
			const url = new URL(req.url ?? "/", "http://x");
			if (url.pathname === "/api") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end('{"api":true}');
				return;
			}
			if (url.pathname === "/injected") {
				res.writeHead(200, { "content-type": "text/plain" });
				res.end("server-side");
				return;
			}
			res.writeHead(200, {
				"content-type": "text/html; charset=utf-8",
				"set-cookie": "sid=proxy-secret; Path=/; HttpOnly",
			});
			res.end(`<!doctype html><html><head><title>Proxy Fixture</title></head><body>
				<h1>Proxy Fixture</h1>
				<script>
					console.log("page loaded");
					fetch("/api").then((r) => r.json()).then((v) => console.log("api", JSON.stringify(v)));
					const ws = new WebSocket("ws://127.0.0.1:${wsFixture.port}/ws");
					ws.onopen = () => ws.send("hello");
					ws.onmessage = (event) => console.log("ws", String(event.data));
				</script>
			</body></html>`);
		});
		const pagePort = await listen(pageServer);
		cleanupFns.push(closeServer(pageServer));

		const test: TestEngagement = createTestEngagement({
			allowPrivate: true,
			limits: { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 20 },
			rules: [
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [pagePort, wsFixture.port],
					paths: ["/"],
					methods: ["GET"],
				},
			],
		});
		const securityCalls: Array<{ command: string; args: string[] }> = [];
		const service = new HienaService({
			paths: test.paths,
			headless: true,
			...(mitmdumpPath === null ? {} : { mitmdumpPath }),
			securityRunner: (command, args) => {
				securityCalls.push({ command, args });
				return { status: 0, stdout: "", stderr: "" };
			},
		});
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});

		const proxyPort = await freePort();
		const started = (await service.handleControl("proxy_start", {
			port: proxyPort,
		})) as unknown as ProxyManagerStatus;
		expect(started.running).toBe(true);
		expect(started.available).toBe(true);
		expect(started.address).toBe(`127.0.0.1:${proxyPort}`);
		expect(started.port).toBe(proxyPort);
		expect(typeof started.pid).toBe("number");
		const lsof = spawnSync("lsof", ["-nP", `-iTCP:${proxyPort}`, "-sTCP:LISTEN"], { encoding: "utf8" });
		if (lsof.status === 0) {
			expect(lsof.stdout).toContain(`127.0.0.1:${proxyPort}`);
			expect(lsof.stdout).not.toContain(`*:${proxyPort}`);
		}
		const socketFile = proxySocketFile(test.paths, test.engagement.id);
		expect(statSync(socketFile).mode & 0o777).toBe(0o600);

		const opened = details<{ tab: string; url: string; title: string }>(
			await service.dispatchTool(
				"browser_open",
				{ url: `http://127.0.0.1:${pagePort}/` },
				{ sessionId: "proxy-test" },
			),
		);
		expect(opened.title).toBe("Proxy Fixture");

		type FlowItems = { items: Array<{ id: string; url: string; status: number | null; source: string }> };
		let proxyFlows: FlowItems = { items: [] };
		for (let attempt = 0; attempt < 100; attempt++) {
			proxyFlows = details<FlowItems>(
				await service.dispatchTool(
					"flow_search",
					{ filter: { source: "proxy" }, limit: 100 },
					{ sessionId: "proxy-test" },
				),
			);
			const urls = proxyFlows.items.map((item) => item.url);
			if (
				urls.some((url) => url === `http://127.0.0.1:${pagePort}/`) &&
				urls.some((url) => url.includes(`:${pagePort}/api`)) &&
				urls.some((url) => url.includes(`:${wsFixture.port}/ws`))
			) {
				break;
			}
			await sleep(50);
		}
		const pageFlow = proxyFlows.items.find((item) => item.url === `http://127.0.0.1:${pagePort}/`);
		expect(pageFlow).toBeDefined();
		const apiFlow = proxyFlows.items.find((item) => item.url.includes(`:${pagePort}/api`));
		expect(apiFlow?.status).toBe(200);
		const wsFlow = proxyFlows.items.find((item) => item.url.includes(`:${wsFixture.port}/ws`));
		expect(wsFlow).toBeDefined();

		const pageDetails = details<{
			response: { headers: Array<[string, string]> };
			request: { headers: Array<[string, string]> };
		}>(await service.dispatchTool("flow_get", { flowId: pageFlow?.id as string }, { sessionId: "proxy-test" }));
		expect(pageDetails.response.headers).toContainEqual(["set-cookie", "<redacted>"]);
		expect(JSON.stringify(pageDetails)).not.toContain("proxy-secret");
		const rawPageFlow = test.engagement.store.getFlow(pageFlow?.id as string);
		expect(
			rawPageFlow?.response?.headers.some(
				([name, value]) => name.toLowerCase() === "set-cookie" && value.includes("proxy-secret"),
			),
		).toBe(true);

		type Messages = {
			messages: Array<{ seq: number; direction: string; opcode: string; size: number; preview: string }>;
		};
		let wsMessages: Messages = { messages: [] };
		for (let attempt = 0; attempt < 80; attempt++) {
			wsMessages = details<Messages>(
				await service.dispatchTool("flow_messages", { flowId: wsFlow?.id as string }, { sessionId: "proxy-test" }),
			);
			if (wsMessages.messages.length >= 2) break;
			await sleep(50);
		}
		expect(
			wsMessages.messages.some((m) => m.direction === "sent" && m.opcode === "text" && m.preview === "hello"),
		).toBe(true);
		expect(wsMessages.messages.some((m) => m.direction === "received" && m.preview === "echo: hello")).toBe(true);
		const wsDetails = details<{ wsMessageCount?: number; response: { status: number | null } }>(
			await service.dispatchTool("flow_get", { flowId: wsFlow?.id as string }, { sessionId: "proxy-test" }),
		);
		expect(wsDetails.response.status).toBe(101);
		expect(wsDetails.wsMessageCount).toBeGreaterThanOrEqual(2);

		// A second client on the capture socket can inject protocol envelopes (stats + a flow).
		const socket = connect(socketFile);
		await new Promise<void>((resolve, reject) => {
			socket.once("connect", () => resolve());
			socket.once("error", (error) => reject(error));
		});
		const injectedFlow = {
			type: "flow",
			flow: {
				startedAt: Date.now(),
				durationMs: 4,
				request: {
					method: "GET",
					url: `http://127.0.0.1:${pagePort}/injected`,
					httpVersion: "HTTP/1.1",
					headers: [["Cookie", "injected=secret"]],
					bodyBase64: null,
					bodySize: null,
					bodyTruncated: false,
				},
				response: {
					status: 201,
					httpVersion: "HTTP/1.1",
					mime: "text/plain",
					headers: [["Content-Type", "text/plain"]],
					bodyBase64: Buffer.from("injected-ok").toString("base64"),
					bodySize: 11,
					bodyTruncated: false,
				},
				error: null,
			},
		};
		socket.write(
			`${JSON.stringify({ type: "hello", version: 1, pid: process.pid })}\n${JSON.stringify({ type: "stats", droppedFlows: 3, queueDepth: 0 })}\n${JSON.stringify(injectedFlow)}\n`,
		);
		type ProxyToolStatus = {
			available: boolean;
			running: boolean;
			address?: string;
			capturedFlows: number;
			droppedFlows: number;
			ca: { trusted: boolean };
		};
		let status: ProxyToolStatus = {
			available: false,
			running: false,
			capturedFlows: 0,
			droppedFlows: 0,
			ca: { trusted: false },
		};
		for (let attempt = 0; attempt < 80; attempt++) {
			status = details<ProxyToolStatus>(await service.dispatchTool("proxy_status", {}, { sessionId: "proxy-test" }));
			if (status.droppedFlows >= 3) break;
			await sleep(25);
		}
		expect(status).toMatchObject({
			available: true,
			running: true,
			address: `127.0.0.1:${proxyPort}`,
			droppedFlows: 3,
			ca: { trusted: false },
		});
		let injectedList: FlowItems = { items: [] };
		for (let attempt = 0; attempt < 40; attempt++) {
			injectedList = details<FlowItems>(
				await service.dispatchTool(
					"flow_search",
					{ filter: { source: "proxy", urlText: "/injected" } },
					{ sessionId: "proxy-test" },
				),
			);
			if (injectedList.items.length > 0) break;
			await sleep(25);
		}
		expect(injectedList.items[0]?.status).toBe(201);
		const injectedDetails = details<{ request: { headers: Array<[string, string]> } }>(
			await service.dispatchTool(
				"flow_get",
				{ flowId: injectedList.items[0]?.id as string },
				{ sessionId: "proxy-test" },
			),
		);
		expect(injectedDetails.request.headers).toContainEqual(["Cookie", "<redacted>"]);
		socket.end();
		expect(
			test.engagement.store
				.listAudit()
				.some((event) => event.action === "capture_dropped" && event.detail?.count === 3),
		).toBe(true);

		// Proxy capture does not bypass scope for active tools.
		const denied = await service
			.dispatchTool("http_send", { method: "GET", url: "https://out-of-scope.test/" }, { sessionId: "proxy-test" })
			.catch((error: unknown) => error);
		expect(denied).toBeInstanceOf(HienaError);
		if (denied instanceof HienaError) expect(denied.code).toBe("scope_denied");

		// CA trust uses the injected security runner and reports the fingerprint.
		const trustResult = details<{ trusted: boolean; fingerprint: string; certPath: string }>(
			await service
				.handleControl("proxy_trust_ca")
				.then((value) => ({ content: [], details: value as never }) as ToolResult),
		);
		expect(securityCalls).toHaveLength(1);
		expect(securityCalls[0]?.command).toBe("security");
		expect(securityCalls[0]?.args.slice(0, 5)).toEqual([
			"add-trusted-cert",
			"-r",
			"trustRoot",
			"-k",
			expect.any(String),
		]);
		expect(securityCalls[0]?.args[5]).toBe(trustResult.certPath);
		expect(trustResult.fingerprint).toMatch(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
		const untrustResult = (await service.handleControl("proxy_untrust_ca")) as unknown as {
			trusted: boolean;
			removed: boolean;
		};
		expect(untrustResult.trusted).toBe(false);
		expect(
			test.engagement.store.listAudit().some((event) => event.action === "ca_trusted" && event.actor === "user"),
		).toBe(true);
		expect(
			test.engagement.store.listAudit().some((event) => event.action === "ca_untrusted" && event.actor === "user"),
		).toBe(true);

		// Killing mitmdump does not take the service down; status reports stopped, audit records the exit.
		expect(typeof started.pid).toBe("number");
		process.kill(started.pid as number, "SIGKILL");
		let running = true;
		for (let attempt = 0; attempt < 80 && running; attempt++) {
			const crashStatus = (await service.handleControl("proxy_status")) as unknown as ProxyManagerStatus;
			running = crashStatus.running;
			if (running) await sleep(25);
		}
		expect(running).toBe(false);
		const stillAlive = details<{ engagement: { id: string } }>(
			await service.dispatchTool("scope_status", {}, { sessionId: "proxy-test" }),
		);
		expect(stillAlive.engagement.id).toBe(test.engagement.id);
		expect(test.engagement.store.listAudit().some((event) => event.action === "proxy_exited")).toBe(true);
	});
});
