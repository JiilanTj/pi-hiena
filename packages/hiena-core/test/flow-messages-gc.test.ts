import { existsSync } from "node:fs";
import { afterEach, describe, expect, it } from "vitest";
import {
	type FlowMessageRecord,
	HienaError,
	HienaService,
	parseProxyEnvelope,
	recordExchange,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

let cleanup: (() => void) | null = null;
afterEach(() => {
	cleanup?.();
	cleanup = null;
});

async function addFlow(test: ReturnType<typeof createTestEngagement>): Promise<string> {
	const flow = await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: "http",
			startedAt: 1000,
			durationMs: 2,
			scopeRevision: 1,
			request: { method: "GET", url: "https://app.example.test/ws", headers: [] },
			response: { status: 200, mime: "application/json", headers: [], body: Buffer.from("{}") },
		},
		1024,
	);
	return flow.id;
}

async function addMessage(
	test: ReturnType<typeof createTestEngagement>,
	flowId: string,
	input: {
		direction: "sent" | "received";
		opcode: "text" | "binary";
		payload: Buffer | null;
		truncated?: boolean;
		size?: number;
	},
): Promise<number> {
	let payloadHash: string | null = null;
	if (input.payload !== null && input.payload.length > 0) {
		const stored = await test.engagement.artifacts.store(
			input.payload,
			input.opcode === "text" ? "text/plain" : "application/octet-stream",
		);
		test.engagement.store.recordArtifact(stored.hash, stored.size, stored.mime);
		payloadHash = stored.hash;
	}
	return test.engagement.store.insertFlowMessage({
		flowId,
		direction: input.direction,
		atMs: 2000,
		opcode: input.opcode,
		size: input.size ?? input.payload?.length ?? 0,
		payloadHash,
		payloadTruncated: input.truncated ?? false,
	});
}

describe("flow_messages tool", () => {
	it("lists text/hex previews with truncation flags, paging, and wsMessageCount on flow_get", async () => {
		const test = createTestEngagement();
		cleanup = test.cleanup;
		const flowId = await addFlow(test);
		const seq1 = await addMessage(test, flowId, { direction: "sent", opcode: "text", payload: Buffer.from("hello") });
		const seq2 = await addMessage(test, flowId, {
			direction: "received",
			opcode: "binary",
			payload: Buffer.from([0x00, 0x01, 0x02, 0xff]),
		});
		const seq3 = await addMessage(test, flowId, { direction: "received", opcode: "text", payload: null, size: 0 });
		const seq4 = await addMessage(test, flowId, {
			direction: "sent",
			opcode: "text",
			payload: Buffer.from("retained"),
			truncated: true,
			size: 100,
		});
		expect([seq1, seq2, seq3, seq4]).toEqual([1, 2, 3, 4]);
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump" });
		try {
			const all = details<{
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
			}>(await service.dispatchTool("flow_messages", { flowId }, { sessionId: "messages-test" }));
			expect(all.messages).toHaveLength(4);
			expect(all.nextSeq).toBe(4);
			expect(all.messages[0]).toMatchObject({
				seq: 1,
				direction: "sent",
				atMs: 2000,
				opcode: "text",
				size: 5,
				preview: "hello",
				truncated: false,
			});
			expect(all.messages[1]).toMatchObject({ opcode: "binary", preview: "000102ff", size: 4, truncated: false });
			expect(all.messages[2]).toMatchObject({ opcode: "text", preview: "", size: 0, truncated: false });
			expect(all.messages[3]).toMatchObject({
				opcode: "text",
				preview: "retained",
				size: 100,
				truncated: true,
			});

			const page = details<{
				messages: Array<{ seq: number; preview: string; truncated: boolean }>;
				nextSeq: number;
			}>(
				await service.dispatchTool(
					"flow_messages",
					{ flowId, afterSeq: 1, limit: 2, previewBytes: 3 },
					{ sessionId: "messages-test" },
				),
			);
			expect(page.messages.map((message) => message.seq)).toEqual([2, 3]);
			expect(page.messages[0]?.preview).toBe("000");
			expect(page.messages[0]?.truncated).toBe(true);
			expect(page.nextSeq).toBe(3);

			const flow = details<{ wsMessageCount?: number }>(
				await service.dispatchTool("flow_get", { flowId }, { sessionId: "messages-test" }),
			);
			expect(flow.wsMessageCount).toBe(4);

			const store = new Map<string, FlowMessageRecord[]>();
			store.set(flowId, test.engagement.store.listFlowMessages(flowId, 0, 10));
			expect(store.get(flowId)).toHaveLength(4);
		} finally {
			await service.close();
		}
		expect(test.engagement.store.listFlowMessages(flowId, 0, 10)).toHaveLength(4);
	});

	it("rejects missing flows and invalid arguments", async () => {
		const test = createTestEngagement();
		cleanup = test.cleanup;
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump" });
		try {
			const missing = await service
				.dispatchTool("flow_messages", { flowId: "flw_missing" }, { sessionId: "messages-test" })
				.catch((error: unknown) => error);
			expect(missing).toBeInstanceOf(HienaError);
			if (missing instanceof HienaError) expect(missing.code).toBe("flow_not_found");
			const invalid = await service
				.dispatchTool("flow_messages", { flowId: "flw_x", bogus: true }, { sessionId: "messages-test" })
				.catch((error: unknown) => error);
			expect(invalid).toBeInstanceOf(HienaError);
			if (invalid instanceof HienaError) expect(invalid.code).toBe("invalid_arguments");
		} finally {
			await service.close();
		}
	});
});

describe("proxy_status tool and control", () => {
	it("reports mitmproxy availability and CA state without exposing paths or secrets", async () => {
		const test = createTestEngagement();
		cleanup = test.cleanup;
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump", headless: true });
		try {
			const status = details<{
				available: boolean;
				running: boolean;
				address?: string;
				capturedFlows: number;
				droppedFlows: number;
				ca: { trusted: boolean };
			}>(await service.dispatchTool("proxy_status", {}, { sessionId: "proxy-test" }));
			expect(status).toEqual({
				available: false,
				running: false,
				capturedFlows: 0,
				droppedFlows: 0,
				ca: { trusted: false },
			});
			expect(JSON.stringify(status)).not.toContain("mitmproxy-ca");
			const startError = await service.handleControl("proxy_start", {}).catch((error: unknown) => error);
			expect(startError).toBeInstanceOf(HienaError);
			if (startError instanceof HienaError) expect(startError.code).toBe("proxy_unavailable");
			const badArgs = await service.handleControl("proxy_start", { port: "8080" }).catch((error: unknown) => error);
			expect(badArgs).toBeInstanceOf(HienaError);
			if (badArgs instanceof HienaError) expect(badArgs.code).toBe("invalid_arguments");
		} finally {
			await service.close();
		}
	});

	it("validates addon envelopes at the wire boundary", () => {
		expect(parseProxyEnvelope({ type: "hello", version: 1 })).toEqual({ type: "hello", version: 1 });
		expect(parseProxyEnvelope({ type: "hello", version: "1" })).toBeNull();
		expect(parseProxyEnvelope({ type: "stats", droppedFlows: 3 })).toEqual({ type: "stats", droppedFlows: 3 });
		expect(parseProxyEnvelope({ type: "stats", droppedFlows: -1 })).toBeNull();
		expect(parseProxyEnvelope({ type: "flow", flow: { request: {} } })).toBeNull();
		expect(
			parseProxyEnvelope({ type: "ws_message", key: "k", direction: "sideways", opcode: "text", atMs: 1, size: 1 }),
		).toBeNull();
		expect(
			parseProxyEnvelope({
				type: "ws_message",
				key: "k",
				direction: "sent",
				opcode: "text",
				atMs: 10,
				size: 5,
				bodyBase64: "aGVsbG8=",
				truncated: false,
			}),
		).toMatchObject({ type: "ws_message", key: "k", message: { direction: "sent", size: 5 } });
		const valid = parseProxyEnvelope({
			type: "flow",
			flow: {
				startedAt: 1,
				durationMs: 2,
				request: { method: "get", url: "http://127.0.0.1/x", headers: [["A", "b"]] },
				response: { status: 200, headers: [] },
				error: null,
			},
		});
		expect(valid?.type).toBe("flow");
		if (valid?.type === "flow") expect(valid.flow.request.method).toBe("GET");
	});
});

describe("gc", () => {
	it("removes only unreferenced artifacts and records a gc audit event", async () => {
		const test = createTestEngagement();
		cleanup = test.cleanup;
		const service = new HienaService({ paths: test.paths, mitmdumpPath: "/nonexistent/mitmdump" });
		try {
			const unreferenced = await test.engagement.artifacts.store(Buffer.from("orphan-bytes"), "text/plain");
			test.engagement.store.recordArtifact(unreferenced.hash, unreferenced.size, "text/plain");
			const referencedOnlyByEvidence = await test.engagement.artifacts.store(
				Buffer.from("evidence-bytes"),
				"image/png",
			);
			test.engagement.store.recordArtifact(
				referencedOnlyByEvidence.hash,
				referencedOnlyByEvidence.size,
				"image/png",
			);
			const evidence = test.engagement.store.createEvidence("shot", "note", [
				{ kind: "artifact", ref: referencedOnlyByEvidence.hash },
			]);
			expect(evidence.evidenceId).toMatch(/^evd_/);
			const flow = await recordExchange(
				test.engagement.store,
				test.engagement.artifacts,
				{
					source: "http",
					startedAt: 1,
					durationMs: 1,
					scopeRevision: 1,
					request: { method: "GET", url: "https://app.example.test/", headers: [] },
					response: { status: 200, mime: "text/plain", headers: [], body: Buffer.from("flow-body") },
				},
				1024,
			);
			const flowBodyHash = flow.response?.body?.hash as string;
			expect(existsSync(test.engagement.artifacts.pathFor(unreferenced.hash))).toBe(true);
			const result = details<{ removedArtifacts: number; removedBytes: number }>(
				await service.handleControl("gc").then((value) => ({ content: [], details: value as never }) as ToolResult),
			);
			expect(result.removedArtifacts).toBe(1);
			expect(result.removedBytes).toBe(unreferenced.size);
			expect(existsSync(test.engagement.artifacts.pathFor(unreferenced.hash))).toBe(false);
			expect(existsSync(test.engagement.artifacts.pathFor(referencedOnlyByEvidence.hash))).toBe(true);
			expect(existsSync(test.engagement.artifacts.pathFor(flowBodyHash))).toBe(true);
			expect(test.engagement.store.artifactExists(unreferenced.hash)).toBe(false);
			expect(test.engagement.store.artifactExists(referencedOnlyByEvidence.hash)).toBe(true);
			const audit = test.engagement.store.listAudit();
			expect(audit.some((event) => event.action === "gc" && event.actor === "user")).toBe(true);
		} finally {
			await service.close();
		}
	});
});
