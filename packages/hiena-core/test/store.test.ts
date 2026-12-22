import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
	createEngagement,
	defaultScopePolicy,
	getActiveEngagementId,
	listEngagements,
	openEngagement,
	recordExchange,
	resolveHienaPaths,
	setActiveEngagement,
} from "../src/index.ts";
import { createTestEngagement } from "./support.ts";

let cleanup: (() => void) | null = null;
afterEach(() => {
	cleanup?.();
	cleanup = null;
});

function create() {
	const test = createTestEngagement();
	cleanup = test.cleanup;
	return test;
}

async function addFlow(
	test: ReturnType<typeof create>,
	overrides: {
		url?: string;
		method?: string;
		status?: number;
		source?: "browser" | "http" | "replay";
		parentFlowId?: string;
		body?: string;
	} = {},
) {
	return await recordExchange(
		test.engagement.store,
		test.engagement.artifacts,
		{
			source: overrides.source ?? "http",
			parentFlowId: overrides.parentFlowId ?? null,
			startedAt: Date.now(),
			durationMs: 5,
			scopeRevision: test.engagement.currentScope().revision,
			request: {
				method: overrides.method ?? "GET",
				url: overrides.url ?? "https://app.example.test/api",
				headers: [["Cookie", "session=secret"]],
			},
			response: {
				status: overrides.status ?? 200,
				mime: "application/json",
				headers: [
					["Content-Type", "application/json"],
					["Set-Cookie", "sid=1"],
				],
				body: Buffer.from(overrides.body ?? '{"ok":true}'),
			},
		},
		1024,
	);
}

describe("engagement lifecycle", () => {
	it("creates, lists, activates, and opens engagements with default-deny scope", () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-lifecycle-"));
		const paths = resolveHienaPaths(dir);
		try {
			const created = createEngagement(paths, "demo");
			expect(created.id).toMatch(/^eng_[0-9a-f]{32}$/);
			expect(listEngagements(paths)).toEqual([created]);
			expect(getActiveEngagementId(paths)).toBe(created.id);
			const engagement = openEngagement(paths, created.id);
			try {
				const scope = engagement.currentScope();
				expect(scope.revision).toBe(1);
				expect(scope.policy.rules).toEqual([]);
				expect(scope.policy.network.allowPrivateAddresses).toBe(false);
				expect(scope.policy.limits).toEqual({ requestsPerSecond: 5, perHostPerSecond: 2, maxConcurrent: 4 });
				expect(scope.policy).toEqual(defaultScopePolicy(created.id));
				expect(() =>
					engagement.commitScope(
						{ ...scope.policy, rules: [{ effect: "allow", hosts: ["*.example.test"], paths: ["/"] }] },
						"allow test",
					),
				).not.toThrow();
				expect(engagement.currentScope().revision).toBe(2);
				expect(() =>
					engagement.commitScope(
						{ ...scope.policy, browser: { ...scope.policy.browser, profileId: "other" } },
						"bad",
					),
				).toThrow();
				setActiveEngagement(paths, created.id);
			} finally {
				engagement.close();
			}
			const opened = openEngagement(paths, created.id);
			try {
				const actions = opened.store.listAudit().map((event) => event.action);
				expect(actions).toContain("engagement_created");
				expect(actions).toContain("scope_revision_created");
			} finally {
				opened.close();
			}
		} finally {
			rmSync(dir, { recursive: true, force: true });
		}
	});
});

describe("flow store", () => {
	it("stores flows with raw headers and supports filters, ordering, and cursor paging", async () => {
		const test = create();
		const first = await addFlow(test, { url: "https://app.example.test/api/a", method: "GET", status: 200 });
		const second = await addFlow(test, {
			url: "https://app.example.test/api/b",
			method: "POST",
			status: 404,
			source: "replay",
			parentFlowId: first.id,
		});
		const third = await addFlow(test, { url: "https://other.example.test/x", method: "GET", status: 200 });
		const found = test.engagement.store.searchFlows(
			{ hosts: ["app.example.test"], methods: ["GET"], statuses: [200] },
			50,
		);
		expect(found.items.map((item) => item.id)).toEqual([first.id]);
		const stored = test.engagement.store.getFlow(first.id);
		expect(stored?.request.headers).toEqual([["Cookie", "session=secret"]]);
		const page1 = test.engagement.store.searchFlows({}, 2);
		expect(page1.items).toHaveLength(2);
		expect(page1.nextCursor).toBeDefined();
		const page2 = test.engagement.store.searchFlows({}, 2, page1.nextCursor);
		expect(page2.items).toHaveLength(1);
		expect(new Set([page1.items[0]?.id, page1.items[1]?.id, page2.items[0]?.id])).toEqual(
			new Set([first.id, second.id, third.id]),
		);
		expect(test.engagement.store.searchFlows({ urlText: "/api/b" }, 10).items.map((item) => item.id)).toEqual([
			second.id,
		]);
		expect(test.engagement.store.searchFlows({ parentFlowId: first.id }, 10).items.map((item) => item.id)).toEqual([
			second.id,
		]);
		expect(test.engagement.store.searchFlows({ statuses: [[400, 499]] }, 10).items.map((item) => item.id)).toEqual([
			second.id,
		]);
		expect(test.engagement.store.searchFlows({ source: "replay" }, 10).items.map((item) => item.id)).toEqual([
			second.id,
		]);
	});
});

describe("evidence, findings, and audit", () => {
	it("enforces evidence and finding status rules and records verification", async () => {
		const test = create();
		const flow = await addFlow(test);
		const artifact = await test.engagement.artifacts.store(Buffer.from("png"), "image/png");
		test.engagement.store.recordArtifact(artifact.hash, artifact.size, "image/png");
		expect(() => test.engagement.store.createEvidence("title", "note", [])).toThrow(/at least one/);
		expect(() =>
			test.engagement.store.createEvidence("title", "note", [{ kind: "flow", ref: "flw_missing" }]),
		).toThrow(/Flow not found/);
		const evidence = test.engagement.store.createEvidence("proof", "evidence note", [
			{ kind: "flow", ref: flow.id },
			{ kind: "artifact", ref: artifact.hash },
		]);
		expect(evidence.evidenceId).toMatch(/^evd_/);
		expect(test.engagement.store.listEvidence({ flowId: flow.id }).map((e) => e.evidenceId)).toEqual([
			evidence.evidenceId,
		]);

		const finding = test.engagement.store.createFinding({
			title: "IDOR",
			severity: "high",
			summary: "summary",
			steps: ["open", "replay"],
			evidenceIds: [evidence.evidenceId],
		});
		expect(finding.status).toBe("hypothesis");
		expect(() =>
			test.engagement.store.updateFinding({ findingId: finding.findingId, patch: { status: "reproduced" } }),
		).not.toThrow();
		expect(() =>
			test.engagement.store.updateFinding({
				findingId: finding.findingId,
				removeEvidence: [evidence.evidenceId],
				patch: { status: "reproduced" },
			}),
		).toThrow(/requires at least one evidence/);
		expect(() =>
			test.engagement.store.updateFinding({
				findingId: finding.findingId,
				patch: { status: "verified" as never },
			}),
		).toThrow(/finding_verify/);

		const replay = await addFlow(test, { source: "replay", parentFlowId: flow.id, body: '{"ok":true}' });
		const validation = test.engagement.store.insertValidation({
			findingId: finding.findingId,
			sourceFlowId: flow.id,
			replayFlowId: replay.id,
			check: { kind: "status", equals: 200 },
			passed: true,
			detail: "status equals 200",
		});
		expect(validation.validationId).toMatch(/^val_/);
		expect(test.engagement.store.getFinding(finding.findingId)).toMatchObject({
			status: "verified",
			validationId: validation.validationId,
		});
		const rejected = test.engagement.store.updateFinding({
			findingId: finding.findingId,
			patch: { status: "rejected" },
		});
		expect(rejected.status).toBe("rejected");
		expect(rejected.validationId).toBeNull();
		expect(test.engagement.store.listFindings({ status: "rejected" }, 10).map((f) => f.findingId)).toEqual([
			finding.findingId,
		]);

		test.engagement.store.appendAudit({
			at: 1,
			actor: "agent",
			action: "tool_call",
			decision: "ok",
			detail: { tool: "test" },
		});
		const audit = test.engagement.store.listAudit();
		expect(audit.some((event) => event.action === "tool_call" && event.detail?.tool === "test")).toBe(true);
		const actions = audit.map((event) => event.action);
		expect(actions.indexOf("engagement_created")).toBeLessThan(actions.indexOf("scope_revision_created"));
	});
});
