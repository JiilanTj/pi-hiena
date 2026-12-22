import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import type { AssistantMessage } from "@earendil-works/pi-ai";
import { createModels } from "@earendil-works/pi-ai/models";
import { fauxAssistantMessage, fauxProvider, fauxText, fauxToolCall } from "@earendil-works/pi-ai/providers/faux";
import { AssistantEntry, ToolResultEntry } from "@earendil-works/pi-durable";
import {
	createEngagement,
	type Engagement,
	type HienaPaths,
	HienaService,
	openActiveEngagement,
	resolveHienaPaths,
	startServiceServer,
} from "@pi-hiena/core";
import { afterEach, describe, expect, it } from "vitest";
import { openHienaRuntime, type PendingApproval, settledAnswerText, waitForSettled } from "../src/runtime.ts";

async function sleep(ms: number): Promise<void> {
	await new Promise((resolve) => setTimeout(resolve, ms));
}

interface RuntimeFixture {
	dir: string;
	paths: HienaPaths;
	engagement: Engagement;
	service: HienaService;
	server: Awaited<ReturnType<typeof startServiceServer>>;
	faux: ReturnType<typeof fauxProvider>;
	models: ReturnType<typeof createModels>;
	cleanup(): Promise<void>;
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function setup(): Promise<RuntimeFixture> {
	const dir = mkdtempSync(join(tmpdir(), "hiena-runtime-"));
	const paths = resolveHienaPaths(dir);
	createEngagement(paths, "runtime-test");
	const engagement = openActiveEngagement(paths);
	const service = new HienaService({ paths, mitmdumpPath: "/nonexistent/mitmdump" });
	const server = await startServiceServer(service, paths);
	const faux = fauxProvider();
	const models = createModels();
	models.setProvider(faux.provider);
	const cleanup = async () => {
		await server.close();
		try {
			engagement.close();
		} catch {
			// closed in a test
		}
		rmSync(dir, { recursive: true, force: true });
	};
	cleanupFns.push(cleanup);
	return { dir, paths, engagement, service, server, faux, models, cleanup };
}

/** Reads transcript entries and extracts tool result texts from the root conversation. */
async function toolResultTexts(runtime: Awaited<ReturnType<typeof openHienaRuntime>>): Promise<string[]> {
	const page = await runtime.conversation.entries({}, 100, undefined, BACKGROUND_CONTEXT);
	const texts: string[] = [];
	for (const entry of page.items) {
		if (!ToolResultEntry.is(entry)) continue;
		const message = entry.model?.[0];
		if (message === undefined || message.role !== "toolResult") continue;
		texts.push(message.content.map((part) => (part.type === "text" ? part.text : "")).join(""));
	}
	return texts;
}

async function lastAssistantText(runtime: Awaited<ReturnType<typeof openHienaRuntime>>): Promise<string> {
	const page = await runtime.conversation.entries({ order: "ascending" }, 100, undefined, BACKGROUND_CONTEXT);
	let text = "";
	for (const entry of page.items) {
		if (!AssistantEntry.is(entry)) continue;
		const message = entry.model?.[0] as AssistantMessage | undefined;
		if (message?.role === "assistant") {
			text = message.content
				.map((part: { type: string; text?: string }) => (part.type === "text" ? (part.text ?? "") : ""))
				.join("");
		}
	}
	return text;
}

describe("standalone durable runtime", () => {
	it("persists conversations in the engagement DB across restart and calls Hiena tools through the service", async () => {
		const { paths, engagement, faux, models } = await setup();
		const dbFile = join(engagement.dir, "hiena.sqlite");
		faux.setResponses([
			fauxAssistantMessage([fauxToolCall("scope_status", {}, { id: "scope-1" })], { stopReason: "toolUse" }),
			fauxAssistantMessage([fauxText("Session answer one")]),
		]);
		const first = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models,
			model: { provider: "faux", modelId: "faux-1" },
			approvalTools: async () => [],
		});
		try {
			const submission = await first.conversation.submit(
				{ type: "input", content: "First prompt" },
				BACKGROUND_CONTEXT,
			);
			const settled = await waitForSettled(first, submission);
			expect(settled.status).toBe("done");
			if (settled.status === "done" && settled.type === "input") {
				expect(await settledAnswerText(first, settled)).toBe("Session answer one");
			}
			const resultTexts = await toolResultTexts(first);
			expect(resultTexts.some((text) => text.includes("runtime-test"))).toBe(true);
			expect(await lastAssistantText(first)).toBe("Session answer one");
		} finally {
			await first.close();
		}

		// Reopen: same conversation history and durable tables in the engagement DB.
		faux.setResponses([fauxAssistantMessage([fauxText("Session answer two")])]);
		const second = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models,
			approvalTools: async () => [],
		});
		try {
			expect(await lastAssistantText(second)).toBe("Session answer one");
			const submission = await second.conversation.submit(
				{ type: "input", content: "Second prompt" },
				BACKGROUND_CONTEXT,
			);
			const settled = await waitForSettled(second, submission);
			expect(settled.status).toBe("done");
			if (settled.status === "done" && settled.type === "input") {
				expect(await settledAnswerText(second, settled)).toBe("Session answer two");
			}
			const page = await second.conversation.entries({}, 100, undefined, BACKGROUND_CONTEXT);
			expect(page.items.length).toBeGreaterThanOrEqual(4);
		} finally {
			await second.close();
		}

		// Engagement tables stay intact alongside Durable's prefixed tables.
		const engagementAgain = openActiveEngagement(paths);
		try {
			expect(engagementAgain.name).toBe("runtime-test");
			expect(engagementAgain.currentScope().revision).toBe(1);
		} finally {
			engagementAgain.close();
		}
	});

	it("parks approval-gated tool calls durably, survives restart, and delivers approval/denial signals", async () => {
		const { paths, engagement, service, faux, models } = await setup();
		const dbFile = join(engagement.dir, "hiena.sqlite");
		const approvalTools = async () => ["scope_status"];
		const scopeAuditCount = () =>
			engagement.store
				.listAudit()
				.filter((event) => event.action === "tool_call" && event.detail?.tool === "scope_status").length;

		// 1. Park, restart while the tool call waits for approval, then approve on the new runtime.
		faux.setResponses([
			fauxAssistantMessage([fauxToolCall("scope_status", {}, { id: "approve-1" })], { stopReason: "toolUse" }),
			fauxAssistantMessage([fauxText("Approved and done")]),
		]);
		const before = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models,
			model: { provider: "faux", modelId: "faux-1" },
			approvalTools,
		});
		const submission = await before.conversation.submit(
			{ type: "input", content: "Please check scope" },
			BACKGROUND_CONTEXT,
		);
		for (let attempt = 0; attempt < 100 && before.pendingApprovals.size === 0; attempt++) await sleep(25);
		expect(before.pendingApprovals.size).toBe(1);
		const pending = [...before.pendingApprovals.values()][0] as PendingApproval;
		expect(pending.tool).toBe("scope_status");
		expect(scopeAuditCount()).toBe(0);
		const submissionId = submission.id;
		await before.close();

		// Reopened runtime: the submission is still pending and the gate is discoverable from the task graph.
		const after = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models,
			approvalTools,
		});
		try {
			const reacquired = await after.harness.submission(submissionId, BACKGROUND_CONTEXT);
			expect(reacquired).toBeDefined();
			const asked: PendingApproval[] = [];
			const settled = await waitForSettled(after, reacquired!, {
				ask: async (request) => {
					asked.push(request);
					return true;
				},
			});
			expect(asked.length).toBeGreaterThanOrEqual(1);
			expect(asked[0]?.tool).toBe("scope_status");
			expect(settled.status).toBe("done");
			if (settled.status === "done" && settled.type === "input") {
				expect(await settledAnswerText(after, settled)).toBe("Approved and done");
			}
			expect(scopeAuditCount()).toBe(1);
			const results = await toolResultTexts(after);
			expect(results.some((text) => text.includes("runtime-test"))).toBe(true);
		} finally {
			await after.close();
		}

		// 2. A denial blocks the tool call without executing it.
		faux.setResponses([
			fauxAssistantMessage([fauxToolCall("scope_status", { bogus: true }, { id: "deny-1" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage([fauxText("Denied then answered")]),
		]);
		const deniedRuntime = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models,
			approvalTools,
		});
		try {
			const beforeDeniedCalls = scopeAuditCount();
			const deniedSubmission = await deniedRuntime.conversation.submit(
				{ type: "input", content: "Try a gated call" },
				BACKGROUND_CONTEXT,
			);
			const denied = await waitForSettled(deniedRuntime, deniedSubmission, { ask: async () => false });
			expect(denied.status).toBe("done");
			if (denied.status === "done" && denied.type === "input") {
				expect(await settledAnswerText(deniedRuntime, denied)).toBe("Denied then answered");
			}
			expect(scopeAuditCount()).toBe(beforeDeniedCalls);
			const results = await toolResultTexts(deniedRuntime);
			expect(results.some((text) => text.includes("Denied by user approval gate"))).toBe(true);
		} finally {
			await deniedRuntime.close();
		}
		void service;
	});
});
