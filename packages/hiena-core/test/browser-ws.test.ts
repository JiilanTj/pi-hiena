import { existsSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import { HienaService, type ToolResult } from "../src/index.ts";
import { createTestEngagement } from "./support.ts";
import { startWsFixture } from "./ws-fixture.ts";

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

describe("browser WebSocket capture", () => {
	it("captures handshake flows and WebSocket messages with text/hex previews and paging", async () => {
		if (!chromeAvailable()) return;
		const wsFixture = await startWsFixture();
		cleanupFns.push(wsFixture.close);
		const html = `<!doctype html><html><head><title>WS Fixture</title></head><body>
			<h1>WS</h1>
			<script>
				const ws = new WebSocket("ws://127.0.0.1:${wsFixture.port}/ws");
				ws.onopen = () => {
					console.log("ws open");
					ws.send("hello");
					ws.send(new Uint8Array([1, 2, 3]));
				};
				ws.onmessage = (event) => console.log("ws message", typeof event.data === "string" ? event.data : "binary");
			</script>
		</body></html>`;
		const pageServer: Server = createServer((_req, res) => {
			res.writeHead(200, { "content-type": "text/html; charset=utf-8" });
			res.end(html);
		});
		await new Promise<void>((resolve) => pageServer.listen(0, "127.0.0.1", resolve));
		const address = pageServer.address();
		if (address === null || typeof address === "string") throw new Error("no port");
		const pagePort = address.port;
		cleanupFns.push(async () => {
			await new Promise<void>((resolve) => pageServer.close(() => resolve()));
		});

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
			await service.dispatchTool("browser_open", { url: `http://127.0.0.1:${pagePort}/` }, { sessionId: "ws-test" }),
		);
		const tab = opened.tab;

		let flowId: string | null = null;
		for (let attempt = 0; attempt < 80 && flowId === null; attempt++) {
			const found = details<{ items: Array<{ id: string; status: number | null }> }>(
				await service.dispatchTool(
					"flow_search",
					{ filter: { source: "browser", urlText: `http://127.0.0.1:${wsFixture.port}/ws` } },
					{ sessionId: "ws-test" },
				),
			);
			if (found.items.length > 0) flowId = found.items[0]?.id ?? null;
			else await sleep(50);
		}
		expect(flowId).not.toBeNull();

		type MessagesResult = {
			messages: Array<{
				seq: number;
				direction: string;
				atMs: number;
				opcode: string;
				size: number;
				preview: string;
				truncated: boolean;
			}>;
			nextSeq: number;
		};
		let messages: MessagesResult = { messages: [], nextSeq: 0 };
		for (let attempt = 0; attempt < 80; attempt++) {
			messages = details<MessagesResult>(
				await service.dispatchTool("flow_messages", { flowId: flowId as string }, { sessionId: "ws-test" }),
			);
			if (messages.messages.length >= 4) break;
			await sleep(50);
		}
		const received = messages.messages;
		expect(received.length).toBeGreaterThanOrEqual(4);
		const sentText = received.find((m) => m.direction === "sent" && m.opcode === "text");
		const sentBinary = received.find((m) => m.direction === "sent" && m.opcode === "binary");
		const recvText = received.find((m) => m.direction === "received" && m.opcode === "text");
		const recvBinary = received.find((m) => m.direction === "received" && m.opcode === "binary");
		expect(sentText).toMatchObject({ preview: "hello", size: 5, truncated: false });
		expect(sentBinary).toMatchObject({ preview: "010203", size: 3, truncated: false });
		expect(recvText).toMatchObject({ preview: "echo: hello", size: 11, truncated: false });
		expect(recvBinary).toMatchObject({ preview: "6563686f3a010203", size: 8, truncated: false });

		const flow = details<{ wsMessageCount?: number; response: { status: number | null } }>(
			await service.dispatchTool("flow_get", { flowId: flowId as string }, { sessionId: "ws-test" }),
		);
		expect(flow.response.status).toBe(101);
		expect(flow.wsMessageCount).toBeGreaterThanOrEqual(4);

		const firstSeq = received[0]?.seq as number;
		const paged = details<MessagesResult>(
			await service.dispatchTool(
				"flow_messages",
				{ flowId: flowId as string, afterSeq: firstSeq, limit: 2, previewBytes: 3 },
				{ sessionId: "ws-test" },
			),
		);
		expect(paged.messages).toHaveLength(2);
		expect(paged.messages[0]?.seq).toBe(firstSeq + 1);
		expect(paged.nextSeq).toBe(paged.messages[1]?.seq);
		expect(paged.messages.some((m) => m.preview.length <= 3)).toBe(true);

		await service.dispatchTool("browser_close", { tab }, { sessionId: "ws-test" });
	});
});
