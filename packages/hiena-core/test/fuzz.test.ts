import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
	HienaError,
	HienaService,
	recordExchange,
	type ScopeLimits,
	type ScopeRule,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement, type TestEngagement } from "./support.ts";

interface RecordedRequest {
	method: string;
	url: string;
	headers: IncomingMessage["headers"];
	body: string;
	startedAt: number;
}

interface FuzzFixture {
	port: number;
	requests: RecordedRequest[];
	maxActive: number;
	firstSlowRequest: Promise<void>;
	close(): Promise<void>;
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function startFixture(): Promise<FuzzFixture> {
	const requests: RecordedRequest[] = [];
	let active = 0;
	let maxActive = 0;
	let slowResolve: () => void = () => {};
	const firstSlowRequest = new Promise<void>((resolve) => {
		slowResolve = resolve;
	});
	let slowSeen = false;
	const handler = (req: IncomingMessage, res: ServerResponse) => {
		const chunks: Buffer[] = [];
		req.on("data", (chunk: Buffer) => chunks.push(chunk));
		req.on("end", () => {
			const body = Buffer.concat(chunks).toString("utf8");
			const url = req.url ?? "/";
			const path = new URL(url, "http://127.0.0.1").pathname;
			requests.push({
				method: req.method ?? "",
				url,
				headers: req.headers,
				body,
				startedAt: Date.now(),
			});
			if (path === "/slow" || path.startsWith("/slow/")) {
				if (!slowSeen) {
					slowSeen = true;
					slowResolve();
				}
				active += 1;
				maxActive = Math.max(maxActive, active);
				setTimeout(() => {
					active -= 1;
					if (!res.destroyed && !res.writableEnded) {
						res.writeHead(200, { "content-type": "application/json" });
						res.end(JSON.stringify({ ok: true, path, body }));
					}
				}, 120);
				return;
			}
			if (path === "/post") {
				res.writeHead(201, { "content-type": "application/json" });
				res.end(JSON.stringify({ created: true, body }));
				return;
			}
			res.writeHead(200, { "content-type": "application/json" });
			res.end(
				JSON.stringify({
					ok: true,
					method: req.method,
					url,
					payload: req.headers["x-probe"] ?? null,
					body,
				}),
			);
		});
	};
	const server: Server = createServer(handler);
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("fixture server has no port");
	const port = address.port;
	return {
		port,
		requests,
		get maxActive() {
			return maxActive;
		},
		firstSlowRequest,
		close: async () => {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

async function setup(
	rules: ScopeRule[],
	limits: Partial<ScopeLimits> = {},
): Promise<{ test: TestEngagement; service: HienaService }> {
	const test = createTestEngagement({
		rules,
		allowPrivate: true,
		limits: {
			requestsPerSecond: 100,
			perHostPerSecond: 100,
			maxConcurrent: 8,
			...limits,
		},
	});
	const service = new HienaService({ paths: test.paths });
	cleanupFns.push(async () => {
		await service.close();
		test.cleanup();
	});
	return { test, service };
}

async function addBaseFlow(
	test: TestEngagement,
	input: {
		method: string;
		url: string;
		headers?: Array<[string, string]>;
		body?: string;
	},
): Promise<string> {
	const flow = await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: "http",
			startedAt: Date.now(),
			durationMs: 1,
			scopeRevision: test.engagement.currentScope().revision,
			request: {
				method: input.method,
				url: input.url,
				headers: input.headers ?? [],
				body: input.body === undefined ? null : Buffer.from(input.body),
			},
			response: {
				status: 200,
				mime: "application/json",
				headers: [],
				body: Buffer.from("{}"),
			},
		},
		1024,
	);
	return flow.id;
}

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

interface FuzzDetails {
	payloadSet: string;
	flowId: string;
	selected: number;
	attempted: number;
	cancelled: boolean;
	results: Array<{
		index: number;
		payload: string;
		flowId?: string;
		status?: number | null;
		errorCode?: string;
	}>;
}

async function addPayloads(service: HienaService, name: string, items: string[]): Promise<void> {
	await service.handleControl("payload_add", { name, items });
}

async function tool(service: HienaService, name: string, args: unknown): Promise<ToolResult> {
	return await service.dispatchTool(name, args, { toolCallId: `call-${name}`, sessionId: "fuzz-test" });
}

describe("payload sets and fuzz_batch", () => {
	it("replays a stored flow per payload for query, header, body, and url placements and records flows", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service, test } = await setup([
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [fixture.port],
				paths: ["/"],
				methods: ["GET", "POST"],
			},
		]);
		await addPayloads(service, "query", ["a", "b&c", "d"]);
		await addPayloads(service, "header", ["tok1", "tok2"]);
		await addPayloads(service, "body", ["alpha", "beta"]);
		await addPayloads(service, "url", ["x1", "x2"]);
		const listed = await service.handleControl("payload_list");
		expect(listed).toMatchObject({
			payloadSets: expect.arrayContaining([
				expect.objectContaining({ name: "query", count: 3 }),
				expect.objectContaining({ name: "header", count: 2 }),
			]),
		});
		const storedAudit = test.engagement.store.listAudit();
		expect(storedAudit.some((event) => event.action === "payload_set_added" && event.actor === "user")).toBe(true);

		const baseGet = await addBaseFlow(test, {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/echo`,
			headers: [["X-Base", "yes"]],
		});
		const query = details<FuzzDetails>(
			await tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "query",
				placement: { kind: "query", name: "q" },
				limit: 2,
				concurrency: 2,
			}),
		);
		expect(query).toMatchObject({
			payloadSet: "query",
			flowId: baseGet,
			selected: 2,
			attempted: 2,
			cancelled: false,
		});
		expect(query.results.map((item) => item.index)).toEqual([0, 1]);
		expect(query.results.map((item) => item.status)).toEqual([200, 200]);
		expect(fixture.requests.map((request) => request.url)).toEqual(["/echo?q=a", "/echo?q=b%26c"]);
		expect(fixture.requests.every((request) => request.headers["x-base"] === "yes")).toBe(true);
		for (const result of query.results) {
			expect(result.flowId).toMatch(/^flw_/);
			const flow = test.engagement.store.getFlow(result.flowId as string);
			expect(flow?.source).toBe("replay");
			expect(flow?.parentFlowId).toBe(baseGet);
			expect(flow?.request.url).toContain("/echo?q=");
		}

		const header = details<FuzzDetails>(
			await tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "header",
				placement: { kind: "header", name: "X-Probe" },
				limit: 2,
			}),
		);
		expect(header.attempted).toBe(2);
		expect(fixture.requests.slice(-2).map((request) => request.headers["x-probe"])).toEqual(["tok1", "tok2"]);
		const headerFlow = test.engagement.store.getFlow(header.results[0]?.flowId as string);
		expect(headerFlow?.request.headers).toContainEqual(["X-Probe", "tok1"]);

		const basePost = await addBaseFlow(test, {
			method: "POST",
			url: `http://127.0.0.1:${fixture.port}/post`,
		});
		const body = details<FuzzDetails>(
			await tool(service, "fuzz_batch", {
				flowId: basePost,
				payloadSet: "body",
				placement: { kind: "body", template: '{"name":"{{payload}}"}' },
				limit: 2,
			}),
		);
		expect(body.results.map((item) => item.status)).toEqual([201, 201]);
		expect(fixture.requests.slice(-2).map((request) => request.body)).toEqual([
			'{"name":"alpha"}',
			'{"name":"beta"}',
		]);

		const url = details<FuzzDetails>(
			await tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "url",
				placement: { kind: "url", template: `http://127.0.0.1:${fixture.port}/echo/{{payload}}` },
				limit: 2,
			}),
		);
		expect(url.results.map((item) => item.status)).toEqual([200, 200]);
		expect(fixture.requests.slice(-2).map((request) => request.url)).toEqual(["/echo/x1", "/echo/x2"]);

		const replayFlows = test.engagement.store.searchFlows({ parentFlowId: baseGet }, 200).items;
		expect(replayFlows.length).toBe(6);
		const audit = test.engagement.store.listAudit();
		expect(audit.filter((event) => event.action === "fuzz_batch")).toHaveLength(4);
		expect(
			audit.filter((event) => event.action === "network_request" && event.detail?.source === "replay").length,
		).toBe(8);

		await expect(
			tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "missing",
				placement: { kind: "query", name: "q" },
			}),
		).rejects.toMatchObject({ code: "payload_not_found" });
		await expect(
			tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "query",
				placement: { kind: "url", template: "http://127.0.0.1/echo" },
			}),
		).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(
			tool(service, "fuzz_batch", {
				flowId: baseGet,
				payloadSet: "body",
				placement: { kind: "body", template: '{"name":"{{payload}}"}' },
			}),
		).rejects.toMatchObject({ code: "invalid_arguments" });
		await expect(
			tool(service, "fuzz_batch", {
				flowId: "flw_missing",
				payloadSet: "query",
				placement: { kind: "query", name: "q" },
			}),
		).rejects.toMatchObject({ code: "flow_not_found" });
	});

	it("preflights URL templates against scope and sends nothing when a payload escapes scope", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service, test } = await setup([
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [fixture.port],
				paths: ["/api"],
				methods: ["GET"],
			},
		]);
		await addPayloads(service, "escape", ["ok", "../../secret"]);
		const base = await addBaseFlow(test, {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/api/base`,
		});
		let error: HienaError | undefined;
		try {
			await tool(service, "fuzz_batch", {
				flowId: base,
				payloadSet: "escape",
				placement: { kind: "url", template: `http://127.0.0.1:${fixture.port}/api/{{payload}}` },
				limit: 2,
			});
		} catch (caught) {
			error = caught as HienaError;
		}
		expect(error).toBeInstanceOf(HienaError);
		expect(error?.code).toBe("scope_denied");
		expect(error?.details).toMatchObject({ payloadIndex: 1 });
		expect(fixture.requests).toHaveLength(0);
		expect(test.engagement.store.searchFlows({ parentFlowId: base }, 50).items).toHaveLength(0);
		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "tool_call" && event.errorCode === "scope_denied")).toBe(true);
	});

	it("waits on rate limits and never exceeds maxConcurrent", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service, test } = await setup(
			[
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [fixture.port],
					paths: ["/"],
					methods: ["GET"],
				},
			],
			{ requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 1 },
		);
		await addPayloads(service, "slow", ["1", "2", "3", "4"]);
		const base = await addBaseFlow(test, {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/slow`,
		});
		const run = details<FuzzDetails>(
			await tool(service, "fuzz_batch", {
				flowId: base,
				payloadSet: "slow",
				placement: { kind: "query", name: "n" },
				limit: 4,
				concurrency: 4,
			}),
		);
		expect(run.attempted).toBe(4);
		expect(run.results.map((item) => item.index)).toEqual([0, 1, 2, 3]);
		expect(run.results.every((item) => item.status === 200)).toBe(true);
		expect(fixture.maxActive).toBe(1);

		// Rate limit: 10 tokens initial at 10/s, then 3 extra requests wait ~100 ms each.
		const rateLimited = await setup(
			[
				{
					effect: "allow",
					hosts: ["127.0.0.1"],
					schemes: ["http"],
					ports: [fixture.port],
					paths: ["/"],
					methods: ["GET"],
				},
			],
			{ requestsPerSecond: 10, perHostPerSecond: 10, maxConcurrent: 4 },
		);
		await addPayloads(
			rateLimited.service,
			"burst",
			Array.from({ length: 13 }, (_, index) => `p${index}`),
		);
		const baseBurst = await addBaseFlow(rateLimited.test, {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/echo`,
		});
		const started = Date.now();
		const burst = details<FuzzDetails>(
			await tool(rateLimited.service, "fuzz_batch", {
				flowId: baseBurst,
				payloadSet: "burst",
				placement: { kind: "query", name: "p" },
				limit: 13,
				concurrency: 4,
			}),
		);
		const elapsed = Date.now() - started;
		expect(burst.attempted).toBe(13);
		expect(burst.results.every((item) => item.status === 200 && item.errorCode === undefined)).toBe(true);
		expect(elapsed).toBeGreaterThanOrEqual(150);
	});

	it("stops on cancel, aborts the in-flight request, records a cancelled flow, and stops scheduling", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service, test } = await setup([
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [fixture.port],
				paths: ["/"],
				methods: ["GET"],
			},
		]);
		await addPayloads(service, "many", ["1", "2", "3", "4", "5"]);
		const base = await addBaseFlow(test, {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/slow`,
		});
		const controller = new AbortController();
		const pending = service.dispatchTool(
			"fuzz_batch",
			{
				flowId: base,
				payloadSet: "many",
				placement: { kind: "query", name: "n" },
				limit: 5,
				concurrency: 1,
			},
			{ signal: controller.signal },
		);
		await fixture.firstSlowRequest;
		controller.abort();
		const result = details<FuzzDetails>(await pending);
		expect(result.cancelled).toBe(true);
		expect(result.attempted).toBe(1);
		expect(result.results).toHaveLength(1);
		expect(result.results[0]?.errorCode).toBe("cancelled");
		const cancelledFlow = test.engagement.store.getFlow(result.results[0]?.flowId as string);
		expect(cancelledFlow?.error?.code).toBe("cancelled");
		expect(cancelledFlow?.parentFlowId).toBe(base);
		const flows = test.engagement.store.searchFlows({ parentFlowId: base }, 50).items;
		expect(flows).toHaveLength(1);
		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.action === "network_request" &&
					event.detail?.source === "replay" &&
					event.errorCode === "cancelled",
			),
		).toBe(true);
		expect(audit.some((event) => event.action === "fuzz_batch" && event.decision === "cancelled")).toBe(true);
		await new Promise((resolve) => setTimeout(resolve, 150));

		// Already aborted before dispatch: no request is sent.
		const beforeStart = new AbortController();
		beforeStart.abort();
		const skipped = details<FuzzDetails>(
			await service.dispatchTool(
				"fuzz_batch",
				{
					flowId: base,
					payloadSet: "many",
					placement: { kind: "query", name: "n" },
					limit: 5,
					concurrency: 1,
				},
				{ signal: beforeStart.signal },
			),
		);
		expect(skipped.cancelled).toBe(true);
		expect(skipped.attempted).toBe(0);
	});
});
