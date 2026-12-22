import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
	HienaError,
	HienaService,
	type KeychainRunner,
	type PresentedFlowDetails,
	type PresentedFlowResult,
	parseCredentialInput,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

interface FakeKeychain {
	runner: KeychainRunner;
	secrets: Map<string, string>;
	calls: Array<{ args: string[] }>;
}

function fakeKeychain(): FakeKeychain {
	const secrets = new Map<string, string>();
	const calls: Array<{ args: string[] }> = [];
	const runner: KeychainRunner = (_command, args) => {
		calls.push({ args });
		const flag = (name: string): string | undefined => {
			const index = args.indexOf(name);
			return index === -1 ? undefined : args[index + 1];
		};
		const command = args[0];
		if (command === "find-generic-password") {
			const account = flag("-a") ?? "";
			const secret = secrets.get(account);
			if (secret === undefined) return { status: 44, stdout: "", stderr: "could not be found" };
			return { status: 0, stdout: `${secret}\n`, stderr: "" };
		}
		if (command === "add-generic-password") {
			const account = flag("-a") ?? "";
			const secret = flag("-w") ?? "";
			secrets.set(account, secret);
			return { status: 0, stdout: "", stderr: "" };
		}
		if (command === "delete-generic-password") {
			const account = flag("-a") ?? "";
			secrets.delete(account);
			return { status: 0, stdout: "", stderr: "" };
		}
		return { status: 1, stdout: "", stderr: `unknown command ${command}` };
	};
	return { runner, secrets, calls };
}

let fixtureServer: Server | null = null;
let cleanup: (() => Promise<void> | void) | null = null;
afterEach(async () => {
	if (fixtureServer !== null) {
		await new Promise<void>((resolve) => fixtureServer?.close(() => resolve()));
		fixtureServer = null;
	}
	await cleanup?.();
	cleanup = null;
});

async function startFixture(): Promise<{
	port: number;
	requests: Array<{ url: string; headers: IncomingMessage["headers"] }>;
}> {
	const requests: Array<{ url: string; headers: IncomingMessage["headers"] }> = [];
	const server = createServer((req: IncomingMessage, res: ServerResponse) => {
		requests.push({ url: req.url ?? "/", headers: req.headers });
		res.writeHead(200, { "content-type": "application/json" });
		res.end('{"ok":true}');
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("no port");
	fixtureServer = server;
	return { port: address.port, requests };
}

async function setup() {
	const fixture = await startFixture();
	const test = createTestEngagement({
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
	const keychain = fakeKeychain();
	const service = new HienaService({ paths: test.paths, headless: true, keychainRunner: keychain.runner });
	cleanup = async () => {
		await service.close();
		test.cleanup();
	};
	return { fixture, test, service, keychain };
}

describe("credential input parsing", () => {
	it("accepts JSON header maps/pairs and 'Name: value' lines and rejects malformed input", () => {
		expect(parseCredentialInput('{"headers":{"Authorization":"Bearer a"}}')).toEqual([["Authorization", "Bearer a"]]);
		expect(parseCredentialInput('{"headers":[["Cookie","sid=1"],["Accept","*/*"]]}')).toEqual([
			["Cookie", "sid=1"],
			["Accept", "*/*"],
		]);
		expect(parseCredentialInput("Authorization: Bearer b\nCookie: sid=2\n")).toEqual([
			["Authorization", "Bearer b"],
			["Cookie", "sid=2"],
		]);
		expect(() => parseCredentialInput("")).toThrow(/empty/);
		expect(() => parseCredentialInput("no colon here")).toThrow(/Name: value/);
		expect(() => parseCredentialInput("Bad Name: value")).toThrow(/Invalid header name/);
		expect(() => parseCredentialInput('{"headers":{"X-Test":"a\\r\\nInjected: 1"}}')).toThrow(/Invalid header value/);
		expect(() => parseCredentialInput('{"headers":{}}')).toThrow(/at least one/);
	});
});

describe("credential profiles and auth injection", () => {
	it("stores profiles in Keychain via control actions without exposing secrets in results or audit", async () => {
		const { service, test, keychain } = await setup();
		const secretValue = "Bearer super-secret-token";
		const added = (await service.handleControl("credential_add", {
			name: "api",
			headers: [
				["Authorization", secretValue],
				["X-Cred", "cred-value"],
			],
		})) as unknown as { name: string; headerNames: string[] };
		expect(added).toEqual({ name: "api", headerNames: ["Authorization", "X-Cred"] });
		expect(JSON.stringify(added)).not.toContain("super-secret-token");
		expect(keychain.secrets.size).toBe(1);
		expect([...keychain.secrets.values()][0]).toContain("super-secret-token");
		expect(keychain.calls.some((call) => call.args[0] === "add-generic-password")).toBe(true);

		const listed = (await service.handleControl("credential_list")) as unknown as { credentials: string[] };
		expect(listed).toEqual({ credentials: ["api"] });
		const auditAfterAdd = test.engagement.store.listAudit();
		expect(auditAfterAdd.some((event) => event.action === "credential_added" && event.detail?.name === "api")).toBe(
			true,
		);
		expect(JSON.stringify(auditAfterAdd)).not.toContain("super-secret-token");

		const removed = (await service.handleControl("credential_remove", { name: "api" })) as unknown as {
			removed: boolean;
		};
		expect(removed).toEqual({ removed: true });
		expect(keychain.secrets.size).toBe(0);
		expect(
			((await service.handleControl("credential_list")) as unknown as { credentials: string[] }).credentials,
		).toEqual([]);
		expect(() => service.handleControl("credential_add", { name: "../bad", headers: [["A", "b"]] })).rejects.toThrow(
			/name/i,
		);
	});

	it("injects credential headers for http_send and never leaks values into flows, tools, or audit", async () => {
		const { fixture, service, test } = await setup();
		const secretValue = "Bearer super-secret-token";
		await service.handleControl("credential_add", {
			name: "api",
			headers: [
				["Authorization", secretValue],
				["Cookie", "sid=cred-cookie"],
				["X-Cred", "cred-value"],
			],
		});
		const result = await service.dispatchTool(
			"http_send",
			{
				method: "GET",
				url: `http://127.0.0.1:${fixture.port}/auth`,
				auth: { kind: "credential", name: "api" },
				headers: [["X-Test", "caller"]],
			},
			{ sessionId: "cred-test", toolCallId: "cred-http" },
		);
		const flow = details<PresentedFlowResult>(result);
		expect(flow.response?.status).toBe(200);
		const request = fixture.requests.at(-1);
		expect(request?.headers.authorization).toBe(secretValue);
		expect(request?.headers.cookie).toBe("sid=cred-cookie");
		expect(request?.headers["x-cred"]).toBe("cred-value");
		expect(request?.headers["x-test"]).toBe("caller");
		const serialized = JSON.stringify(result);
		expect(serialized).not.toContain("super-secret-token");
		expect(serialized).not.toContain("cred-cookie");

		const flowDetails = details<PresentedFlowDetails>(
			await service.dispatchTool("flow_get", { flowId: flow.flowId }, { sessionId: "cred-test" }),
		);
		expect(flowDetails.request.headers).toContainEqual(["Authorization", "<redacted>"]);
		expect(flowDetails.request.headers).toContainEqual(["Cookie", "<redacted>"]);
		expect(JSON.stringify(flowDetails)).not.toContain("super-secret-token");
		expect(JSON.stringify(flowDetails)).not.toContain("cred-cookie");

		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) => event.action === "credential_used" && event.actor === "agent" && event.detail?.name === "api",
			),
		).toBe(true);
		expect(JSON.stringify(audit)).not.toContain("super-secret-token");
		expect(JSON.stringify(audit)).not.toContain("cred-cookie");
	});

	it("applies credential/inherit/none auth modes on flow_replay", async () => {
		const { fixture, service } = await setup();
		await service.handleControl("credential_add", {
			name: "api",
			headers: [
				["Authorization", "Bearer profile-secret"],
				["Cookie", "sid=profile-cookie"],
			],
		});
		const base = details<PresentedFlowResult>(
			await service.dispatchTool(
				"http_send",
				{
					method: "GET",
					url: `http://127.0.0.1:${fixture.port}/base`,
					headers: [
						["Cookie", "sid=parent-cookie"],
						["Authorization", "Bearer parent-secret"],
						["X-Keep", "yes"],
					],
				},
				{ sessionId: "cred-test" },
			),
		);
		// Credential replaces inherited sensitive headers while keeping non-sensitive base headers.
		const credentialReplay = details<PresentedFlowResult>(
			await service.dispatchTool(
				"flow_replay",
				{ flowId: base.flowId, auth: { kind: "credential", name: "api" } },
				{ sessionId: "cred-test" },
			),
		);
		expect(credentialReplay.response?.status).toBe(200);
		let last = fixture.requests.at(-1);
		expect(last?.headers.authorization).toBe("Bearer profile-secret");
		expect(last?.headers.cookie).toBe("sid=profile-cookie");
		expect(last?.headers["x-keep"]).toBe("yes");

		// "none" strips inherited credential headers.
		await service.dispatchTool(
			"flow_replay",
			{ flowId: base.flowId, auth: { kind: "none" } },
			{ sessionId: "cred-test" },
		);
		last = fixture.requests.at(-1);
		expect(last?.headers.authorization).toBeUndefined();
		expect(last?.headers.cookie).toBeUndefined();
		expect(last?.headers["x-keep"]).toBe("yes");

		// Default inherit keeps stored raw credentials.
		await service.dispatchTool("flow_replay", { flowId: base.flowId }, { sessionId: "cred-test" });
		last = fixture.requests.at(-1);
		expect(last?.headers.authorization).toBe("Bearer parent-secret");
		expect(last?.headers.cookie).toBe("sid=parent-cookie");

		const missing = await service
			.dispatchTool(
				"http_send",
				{ method: "GET", url: `http://127.0.0.1:${fixture.port}/x`, auth: { kind: "credential", name: "nope" } },
				{ sessionId: "cred-test" },
			)
			.catch((error: unknown) => error);
		expect(missing).toBeInstanceOf(HienaError);
		if (missing instanceof HienaError) expect(missing.code).toBe("credential_not_found");
	});
});
