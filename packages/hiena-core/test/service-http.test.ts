import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
	type FindingRecord,
	HienaError,
	HienaService,
	type PresentedFlowDetails,
	type PresentedFlowResult,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement, type TestEngagement } from "./support.ts";

interface FixtureServer {
	server: Server;
	port: number;
	requests: Array<{ method: string; url: string; headers: IncomingMessage["headers"]; body: string }>;
	close(): Promise<void>;
}

async function startFixture(): Promise<FixtureServer> {
	const requests: FixtureServer["requests"] = [];
	const handler = (req: IncomingMessage, res: ServerResponse) => {
		const chunks: Buffer[] = [];
		req.on("data", (chunk: Buffer) => chunks.push(chunk));
		req.on("end", () => {
			const body = Buffer.concat(chunks).toString("utf8");
			requests.push({ method: req.method ?? "", url: req.url ?? "", headers: req.headers, body });
			const url = new URL(req.url ?? "/", "http://127.0.0.1");
			if (url.pathname === "/echo") {
				res.writeHead(200, { "content-type": "application/json", "set-cookie": "sid=response-secret; HttpOnly" });
				res.end(JSON.stringify({ ok: true, method: req.method }));
				return;
			}
			if (url.pathname === "/json") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end('{"user":{"role":"user","name":"alice"}}');
				return;
			}
			if (url.pathname === "/json-admin") {
				res.writeHead(200, { "content-type": "application/json" });
				res.end('{"user":{"role":"admin","name":"alice"}}');
				return;
			}
			if (url.pathname === "/post") {
				res.writeHead(201, { "content-type": "application/json" });
				res.end('{"created":true}');
				return;
			}
			if (url.pathname === "/redirect") {
				res.writeHead(302, { location: "/echo?from=redirect" });
				res.end();
				return;
			}
			if (url.pathname === "/flaky") {
				const hits = requests.filter((request) => request.url === "/flaky").length;
				if (hits === 1) {
					res.writeHead(429, { "retry-after": "0" });
					res.end("slow down");
					return;
				}
				res.writeHead(200, { "content-type": "application/json" });
				res.end('{"ok":true}');
				return;
			}
			if (url.pathname === "/redirect-out") {
				res.writeHead(302, { location: "http://out-of-scope.test/" });
				res.end();
				return;
			}
			if (url.pathname === "/redirect-other-port") {
				res.writeHead(302, { location: `http://127.0.0.1:${port + 1}/` });
				res.end();
				return;
			}
			res.writeHead(404, { "content-type": "text/plain" });
			res.end("not found");
		});
	};
	const server = createServer(handler);
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("fixture server has no port");
	const port = address.port;
	return {
		server,
		port,
		requests,
		close: async () => {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function setup(
	rules: Array<Record<string, unknown>>,
	options: {
		allowPrivate?: boolean;
		limits?: { requestsPerSecond: number; perHostPerSecond: number; maxConcurrent: number };
	} = {},
): Promise<{ test: TestEngagement; service: HienaService }> {
	const test = createTestEngagement({
		rules: rules as never,
		allowPrivate: options.allowPrivate ?? true,
		limits: options.limits ?? { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 20 },
	});
	const service = new HienaService({ paths: test.paths });
	cleanupFns.push(async () => {
		await service.close();
		test.cleanup();
	});
	return { test, service };
}

async function tool(service: HienaService, name: string, args: unknown): Promise<ToolResult> {
	return await service.dispatchTool(name, args, { toolCallId: `call-${name}`, sessionId: "test-session" });
}

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

async function expectToolError(promise: Promise<unknown>): Promise<HienaError> {
	try {
		await promise;
	} catch (error) {
		expect(error).toBeInstanceOf(HienaError);
		return error as HienaError;
	}
	throw new Error("expected tool error");
}

describe("guarded http_send and flow tools", () => {
	it("sends in-scope requests, records raw flows, redacts headers, and redacts audit args", async () => {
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
		const result = await tool(service, "http_send", {
			method: "GET",
			url: `http://127.0.0.1:${fixture.port}/echo`,
			headers: [
				["Cookie", "session=secret"],
				["Authorization", "Bearer topsecret"],
				["X-Test", "yes"],
			],
		});
		const flow = details<PresentedFlowResult>(result);
		expect(flow.response?.status).toBe(200);
		const responseHeaders = flow.response?.headers ?? [];
		expect(responseHeaders).toContainEqual(["content-type", "application/json"]);
		expect(responseHeaders).toContainEqual(["set-cookie", "<redacted>"]);
		expect(JSON.stringify(result)).not.toContain("secret");
		expect(fixture.requests[0]?.headers.cookie).toBe("session=secret");
		expect(fixture.requests[0]?.headers.authorization).toBe("Bearer topsecret");

		const rawFlow = test.engagement.store.getFlow(flow.flowId);
		expect(rawFlow?.request.headers).toEqual([
			["Host", `127.0.0.1:${fixture.port}`],
			["Cookie", "session=secret"],
			["Authorization", "Bearer topsecret"],
			["X-Test", "yes"],
			["Accept-Encoding", "gzip, deflate, br"],
		]);
		expect(rawFlow?.scopeRevision).toBe(test.engagement.currentScope().revision);

		const detailsResult = details<PresentedFlowDetails>(await tool(service, "flow_get", { flowId: flow.flowId }));
		expect(detailsResult.request.headers).toEqual([
			["Host", `127.0.0.1:${fixture.port}`],
			["Cookie", "<redacted>"],
			["Authorization", "<redacted>"],
			["X-Test", "yes"],
			["Accept-Encoding", "gzip, deflate, br"],
		]);
		expect(JSON.stringify(detailsResult)).not.toContain("session=secret");
		expect(JSON.stringify(detailsResult)).not.toContain("topsecret");

		const search = details<{ items: Array<{ id: string; method: string; status: number }> }>(
			await tool(service, "flow_search", { filter: { hosts: ["127.0.0.1"], methods: ["GET"], statuses: [200] } }),
		);
		expect(search.items.map((item) => item.id)).toEqual([flow.flowId]);

		const audit = test.engagement.store.listAudit();
		const toolCallAudit = audit.find(
			(event) => event.action === "tool_call" && event.toolCallId === "call-http_send",
		);
		expect(toolCallAudit?.decision).toBe("ok");
		expect(toolCallAudit?.argsRedactedJson).not.toContain("session=secret");
		expect(toolCallAudit?.argsRedactedJson).not.toContain("Bearer topsecret");
		expect(audit.some((event) => event.action === "network_request" && event.decision === "ok")).toBe(true);
	});

	it("replays raw requests with hidden inherited credentials and computes diffs", async () => {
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
		const base = details<PresentedFlowResult>(
			await tool(service, "http_send", {
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/json`,
				headers: [["Cookie", "session=secret"]],
			}),
		);
		const replay = details<PresentedFlowResult>(
			await tool(service, "flow_replay", {
				flowId: base.flowId,
				overrides: {
					url: `http://127.0.0.1:${fixture.port}/json-admin`,
					headers: { set: [["X-Modified", "1"]] },
				},
			}),
		);
		expect(replay.response?.status).toBe(200);
		expect(fixture.requests[1]?.headers.cookie).toBe("session=secret");
		expect(fixture.requests[1]?.headers["x-modified"]).toBe("1");
		const replayRaw = test.engagement.store.getFlow(replay.flowId);
		expect(replayRaw?.source).toBe("replay");
		expect(replayRaw?.parentFlowId).toBe(base.flowId);

		const diff = details<{
			status: { changed: boolean };
			body: { kind: string; changed: boolean; diffPreview?: string };
		}>(await tool(service, "flow_diff", { a: base.flowId, b: replay.flowId }));
		expect(diff.status.changed).toBe(false);
		expect(diff.body.kind).toBe("json");
		expect(diff.body.changed).toBe(true);
		expect(diff.body.diffPreview).toContain("/user/role");

		const bodyReplay = details<PresentedFlowResult>(
			await tool(service, "flow_replay", {
				flowId: base.flowId,
				overrides: {
					method: "POST",
					url: `http://127.0.0.1:${fixture.port}/post`,
					body: { kind: "text", text: "a=1&b=2" },
				},
			}),
		);
		expect(bodyReplay.response?.status).toBe(201);
		expect(fixture.requests[2]?.method).toBe("POST");
		expect(fixture.requests[2]?.body).toBe("a=1&b=2");
		const rawBodyFlow = test.engagement.store.getFlow(bodyReplay.flowId);
		expect(rawBodyFlow?.request.body?.hash).toMatch(/^sha256:/);
	});

	it("follows in-scope redirects as separate flows and denies out-of-scope redirect hops", async () => {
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
		const manual = details<PresentedFlowResult>(
			await tool(service, "http_send", {
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/redirect`,
			}),
		);
		expect(manual.response?.status).toBe(302);
		const followed = details<PresentedFlowResult>(
			await tool(service, "http_send", {
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/redirect`,
				redirects: "follow",
			}),
		);
		expect(followed.response?.status).toBe(200);
		expect(followed.request.url).toBe(`http://127.0.0.1:${fixture.port}/echo?from=redirect`);
		const replay = test.engagement.store.getFlow(followed.flowId);
		expect(replay).toBeDefined();
		expect(test.engagement.store.searchFlows({ hosts: ["127.0.0.1"] }, 50).items.length).toBeGreaterThanOrEqual(3);

		const beforeCount = fixture.requests.length;
		const error = await expectToolError(
			tool(service, "http_send", {
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/redirect-out`,
				redirects: "follow",
			}),
		);
		expect(error.code).toBe("scope_denied");
		expect(error.details?.reason).toBe("redirect_blocked");
		expect(fixture.requests.length).toBe(beforeCount + 1);
		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "scope_denied" && event.decision === "denied")).toBe(true);
	});

	it("backs off on 429/503 with Retry-After in follow mode and records each attempt", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service } = await setup([
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [fixture.port],
				paths: ["/"],
				methods: ["GET"],
			},
		]);
		const result = details<PresentedFlowResult>(
			await tool(service, "http_send", {
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/flaky`,
				redirects: "follow",
			}),
		);
		expect(result.response?.status).toBe(200);
		const statuses = (await tool(service, "flow_search", { filter: { urlText: "/flaky" } })).details as unknown as {
			items: Array<{ status: number }>;
		};
		expect(statuses.items.map((item) => item.status).sort()).toEqual([200, 429]);
	});

	it("denies out-of-scope initial requests and private resolved addresses", async () => {
		const fixture = await startFixture();
		cleanupFns.push(fixture.close);
		const { service, test } = await setup(
			[
				{
					effect: "allow",
					hosts: ["127.0.0.1", "localhost"],
					schemes: ["http"],
					ports: [fixture.port],
					paths: ["/"],
					methods: ["GET"],
				},
			],
			{ allowPrivate: false },
		);
		const denied = await expectToolError(
			tool(service, "http_send", { method: "GET", url: "https://out-of-scope.test/" }),
		);
		expect(denied.code).toBe("scope_denied");
		expect(denied.details?.reason).toBe("not_in_scope");
		const privateDenied = await expectToolError(
			tool(service, "http_send", { method: "GET", url: `http://localhost:${fixture.port}/echo` }),
		);
		expect(privateDenied.code).toBe("scope_denied");
		expect(privateDenied.details?.reason).toBe("private_address");
		expect(fixture.requests).toHaveLength(0);
		expect(test.engagement.store.searchFlows({}, 10).items).toHaveLength(0);
		const audit = test.engagement.store.listAudit();
		expect(audit.filter((event) => event.action === "scope_denied")).toHaveLength(2);
		const failedTool = audit.findLast((event) => event.action === "tool_call");
		expect(failedTool?.decision).toBe("denied");
		expect(failedTool?.errorCode).toBe("scope_denied");
	});

	it("enforces rate limits and records them", async () => {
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
			{ limits: { requestsPerSecond: 1, perHostPerSecond: 1, maxConcurrent: 4 } },
		);
		await tool(service, "http_send", { method: "GET", url: `http://127.0.0.1:${fixture.port}/echo` });
		const error = await expectToolError(
			tool(service, "http_send", { method: "GET", url: `http://127.0.0.1:${fixture.port}/echo` }),
		);
		expect(error.code).toBe("rate_limited");
		expect(typeof error.details?.retryAfterMs).toBe("number");
		expect(test.engagement.store.listAudit().some((event) => event.action === "rate_limited")).toBe(true);
	});

	it("rejects missing credentials and malformed arguments", async () => {
		const { service } = await setup([]);
		const credential = await expectToolError(
			tool(service, "http_send", {
				method: "GET",
				url: "https://app.example.test/",
				auth: { kind: "credential", name: "default" },
			}),
		);
		expect(credential.code).toBe("credential_not_found");
		const unknownField = await expectToolError(
			tool(service, "http_send", { method: "GET", url: "https://app.example.test/", bogus: true }),
		);
		expect(unknownField.code).toBe("invalid_arguments");
		const malformed = await expectToolError(tool(service, "flow_search", { filter: 5 }));
		expect(malformed.code).toBe("invalid_arguments");
	});
});

describe("evidence, findings, and deterministic verification", () => {
	it("creates evidence and findings and requires a passing finding_verify for verified status", async () => {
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
		const flow = details<PresentedFlowResult>(
			await tool(service, "http_send", { method: "GET", url: `http://127.0.0.1:${fixture.port}/json` }),
		);
		const evidence = details<{ evidenceId: string; digest: string }>(
			await tool(service, "evidence_save", { title: "User response", note: "baseline", flows: [flow.flowId] }),
		);
		expect(evidence.evidenceId).toMatch(/^evd_/);
		const evidenceList = details<{ items: Array<{ evidenceId: string; flowIds: string[] }> }>(
			await tool(service, "evidence_list", { flowId: flow.flowId }),
		);
		expect(evidenceList.items[0]?.evidenceId).toBe(evidence.evidenceId);
		expect(evidenceList.items[0]?.flowIds).toEqual([flow.flowId]);

		const finding = details<FindingRecord>(
			await tool(service, "finding_create", {
				title: "Role check",
				severity: "medium",
				targetUrl: `http://127.0.0.1:${fixture.port}/json`,
				summary: "Role field is returned",
				steps: ["request /json"],
				evidenceIds: [evidence.evidenceId],
			}),
		);
		expect(finding.status).toBe("hypothesis");
		const reproduced = details<FindingRecord>(
			await tool(service, "finding_update", { findingId: finding.findingId, patch: { status: "reproduced" } }),
		);
		expect(reproduced.status).toBe("reproduced");
		const directVerified = await expectToolError(
			tool(service, "finding_update", { findingId: finding.findingId, patch: { status: "verified" } }),
		);
		expect(directVerified.code).toBe("invalid_arguments");

		const passed = details<{
			passed: boolean;
			validationId: string;
			replayFlowId: string;
			findingId: string;
			status: string;
		}>(
			await tool(service, "finding_verify", {
				findingId: finding.findingId,
				flowId: flow.flowId,
				check: { kind: "json_equals", pointer: "/user/role", value: "user" },
			}),
		);
		expect(passed.passed).toBe(true);
		expect(passed.status).toBe("verified");
		expect(passed.validationId).toMatch(/^val_/);
		expect(test.engagement.store.getFlow(passed.replayFlowId)?.source).toBe("replay");
		expect(test.engagement.store.getFinding(finding.findingId)?.validationId).toBe(passed.validationId);

		const failingFinding = details<FindingRecord>(
			await tool(service, "finding_create", {
				title: "False claim",
				severity: "high",
				summary: "claim",
				steps: ["step"],
				evidenceIds: [evidence.evidenceId],
			}),
		);
		const failed = details<{ passed: boolean; status: string; validationId: string }>(
			await tool(service, "finding_verify", {
				findingId: failingFinding.findingId,
				flowId: flow.flowId,
				check: { kind: "json_equals", pointer: "/user/role", value: "admin" },
			}),
		);
		expect(failed.passed).toBe(false);
		expect(failed.status).toBe("hypothesis");
		expect(test.engagement.store.getFinding(failingFinding.findingId)?.validationId).toBeNull();

		const headerCheck = details<{ passed: boolean }>(
			await tool(service, "finding_verify", {
				findingId: failingFinding.findingId,
				flowId: flow.flowId,
				check: { kind: "header_contains", name: "content-type", value: "application/json" },
			}),
		);
		expect(headerCheck.passed).toBe(true);
		expect(test.engagement.store.getFinding(failingFinding.findingId)?.status).toBe("verified");

		const list = details<{ items: FindingRecord[] }>(
			await tool(service, "finding_list", { filter: { severity: "high" } }),
		);
		expect(list.items.map((item) => item.findingId)).toEqual([failingFinding.findingId]);
		const got = details<FindingRecord>(await tool(service, "finding_get", { findingId: finding.findingId }));
		expect(got.status).toBe("verified");
	});
});

describe("scope status", () => {
	it("returns the active engagement and current policy without secrets", async () => {
		const { service } = await setup([
			{ effect: "allow", hosts: ["app.example.test"], paths: ["/"], methods: ["GET"] },
		]);
		const status = details<{
			engagement: { id: string; name: string };
			scopeRevision: number;
			policy: { rules: unknown[]; limits: { requestsPerSecond: number } };
		}>(await tool(service, "scope_status", {}));
		expect(status.engagement.name).toBe("test");
		expect(status.scopeRevision).toBe(2);
		expect(status.policy.rules).toHaveLength(1);
		expect(status.policy.limits.requestsPerSecond).toBeGreaterThan(0);
	});
});
