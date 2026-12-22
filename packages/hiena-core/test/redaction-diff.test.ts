import { describe, expect, it } from "vitest";
import {
	ArtifactStore,
	artifactHash,
	diffFlows,
	diffInputFromFlow,
	presentFlowDetails,
	presentFlowResult,
	REDACTED_VALUE,
	recordExchange,
	redactHeaders,
	redactToolArgs,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

describe("header redaction", () => {
	it("masks fixed sensitive headers and extra headers case-insensitively, preserving order", () => {
		const headers: Array<[string, string]> = [
			["Host", "app.example.test"],
			["Cookie", "session=secret"],
			["Set-Cookie", "a=1; HttpOnly"],
			["Authorization", "Bearer topsecret"],
			["X-Custom-Secret", "value"],
		];
		expect(redactHeaders(headers, ["x-custom-secret"])).toEqual([
			["Host", "app.example.test"],
			["Cookie", REDACTED_VALUE],
			["Set-Cookie", REDACTED_VALUE],
			["Authorization", REDACTED_VALUE],
			["X-Custom-Secret", REDACTED_VALUE],
		]);
	});

	it("redacts tool args headers and nested header set arrays without touching other fields", () => {
		const redacted = redactToolArgs({
			method: "GET",
			headers: [
				["Cookie", "a=b"],
				["X-Test", "ok"],
			],
			overrides: {
				headers: {
					set: [
						["Authorization", "Bearer x"],
						["X-Other", "v"],
					],
					remove: ["cookie"],
				},
			},
			body: { kind: "text", text: "plain" },
		});
		expect(JSON.stringify(redacted)).not.toContain("a=b");
		expect(JSON.stringify(redacted)).not.toContain("Bearer x");
		expect(redacted).toMatchObject({
			headers: [
				["Cookie", REDACTED_VALUE],
				["X-Test", "ok"],
			],
			overrides: {
				headers: {
					set: [
						["Authorization", REDACTED_VALUE],
						["X-Other", "v"],
					],
					remove: ["cookie"],
				},
			},
		});
	});
});

describe("flow presentation", () => {
	it("redacts headers, truncates bodies by bodyLimit, and describes binary bodies", async () => {
		const test = createTestEngagement();
		try {
			const flow = await recordExchange(
				test.engagement.store,
				test.engagement.artifacts,
				{
					source: "http",
					startedAt: 1000,
					durationMs: 5,
					scopeRevision: 1,
					request: {
						method: "GET",
						url: "https://app.example.test/api",
						headers: [
							["Cookie", "session=secret"],
							["Accept", "*/*"],
						],
					},
					response: {
						status: 200,
						mime: "text/plain",
						headers: [
							["Set-Cookie", "sid=abc"],
							["Content-Type", "text/plain"],
						],
						body: Buffer.from("0123456789abcdef"),
					},
				},
				1024,
			);
			const result = await presentFlowResult(flow, test.engagement.artifacts, [], 8);
			expect(JSON.stringify(result)).not.toContain("secret");
			expect(JSON.stringify(result)).not.toContain("sid=abc");
			expect(result.response?.headers).toEqual([
				["Set-Cookie", REDACTED_VALUE],
				["Content-Type", "text/plain"],
			]);
			expect(result.response?.bodyPreview).toMatchObject({
				kind: "text",
				text: "01234567",
				truncated: true,
				size: 16,
			});
			const details = await presentFlowDetails(flow, test.engagement.artifacts, [], 8);
			expect(details.request.headers[0]).toEqual(["Cookie", REDACTED_VALUE]);
			expect(details.request.body).toBeUndefined();
			expect(details.response.body?.truncated).toBe(true);

			const binary = await recordExchange(
				test.engagement.store,
				test.engagement.artifacts,
				{
					source: "http",
					startedAt: 1001,
					durationMs: 1,
					scopeRevision: 1,
					request: { method: "GET", url: "https://app.example.test/logo", headers: [] },
					response: {
						status: 200,
						mime: "image/png",
						headers: [],
						body: Buffer.from([0x89, 0x50, 0x4e, 0x47]),
					},
				},
				1024,
			);
			const binaryResult = await presentFlowResult(binary, test.engagement.artifacts, []);
			expect(binaryResult.response?.bodyPreview).toEqual({
				kind: "binary",
				size: 4,
				mime: "image/png",
				artifactHash: artifactHash(Buffer.from([0x89, 0x50, 0x4e, 0x47])),
			});
		} finally {
			test.cleanup();
		}
	});
});

describe("flow diff", () => {
	it("computes deterministic status, header, and JSON body diffs", async () => {
		const test = createTestEngagement();
		try {
			const record = async (status: number, body: string): Promise<ReturnType<typeof diffInputFromFlow>> => {
				const flow = await recordExchange(
					test.engagement.store,
					test.engagement.artifacts,
					{
						source: "http",
						startedAt: 1,
						durationMs: 1,
						scopeRevision: 1,
						request: { method: "GET", url: "https://app.example.test/api/user", headers: [] },
						response: {
							status,
							mime: "application/json",
							headers: [
								["Content-Type", "application/json"],
								["Set-Cookie", "a=1"],
							],
							body: Buffer.from(body),
						},
					},
					1024,
				);
				return diffInputFromFlow(flow, Buffer.from(body), false);
			};
			const a = await record(200, '{"user":{"role":"user","name":"alice"}}');
			const b = await record(200, '{"user":{"role":"admin","name":"alice"}}');
			const diff = diffFlows(a, b, {
				isSensitiveHeader: (name) => name.toLowerCase() === "set-cookie",
				previewLimit: 1024,
			});
			expect(diff.status.changed).toBe(false);
			expect(diff.body).toMatchObject({ kind: "json", changed: true });
			expect(diff.body.diffPreview).toContain("/user/role");
			expect(diff.body.diffPreview).toContain("admin");

			const changedHeaders: ReturnType<typeof diffInputFromFlow> = {
				...a,
				headers: [
					["Content-Type", "application/json"],
					["Set-Cookie", "a=2"],
					["X-New", "1"],
				],
			};
			const headerDiff = diffFlows(a, changedHeaders, {
				isSensitiveHeader: (name) => name.toLowerCase() === "set-cookie",
				previewLimit: 1024,
			});
			expect(headerDiff.headers).toEqual({
				added: ["x-new"],
				removed: [],
				changed: [{ name: "set-cookie", redacted: true }],
			});

			const textA = { ...a, mime: "text/plain", body: Buffer.from("line1\nline2\n") };
			const textB = { ...a, mime: "text/plain", body: Buffer.from("line1\nline3\n") };
			const textDiff = diffFlows(textA, textB, { isSensitiveHeader: () => false, previewLimit: 1024 });
			expect(textDiff.body.changed).toBe(true);
			expect(textDiff.body.diffPreview).toContain("-line2");
			expect(textDiff.body.diffPreview).toContain("+line3");
		} finally {
			test.cleanup();
		}
	});
});

describe("ArtifactStore", () => {
	it("deduplicates content by sha256 and rejects invalid hashes", async () => {
		const test = createTestEngagement();
		try {
			const store = new ArtifactStore(`${test.dir}/artifacts-test`);
			const first = await store.store(Buffer.from("hello"), "text/plain");
			const second = await store.store(Buffer.from("hello"), "text/plain");
			expect(first.hash).toBe(second.hash);
			expect(artifactHash(Buffer.from("hello"))).toBe(first.hash);
			expect((await store.read(first.hash))?.toString()).toBe("hello");
			expect(await store.read(`sha256:${"0".repeat(64)}`)).toBeNull();
			expect(() => store.pathFor("../escape")).toThrow();
		} finally {
			test.cleanup();
		}
	});
});
