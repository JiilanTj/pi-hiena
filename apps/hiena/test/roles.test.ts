import { mkdtempSync, rmSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { createModels, type MutableModels } from "@earendil-works/pi-ai/models";
import {
	type FauxProviderHandle,
	fauxAssistantMessage,
	fauxProvider,
	fauxText,
	fauxToolCall,
} from "@earendil-works/pi-ai/providers/faux";
import { ToolResultEntry } from "@earendil-works/pi-durable";
import {
	createEngagement,
	HienaService,
	openActiveEngagement,
	resolveHienaPaths,
	type ScopeRule,
	startServiceServer,
	type ToolResult,
} from "@pi-hiena/core";
import { TOOLS } from "@pi-hiena/pi/tools";
import { afterEach, describe, expect, it } from "vitest";
import {
	type HienaSubagentRole,
	openHienaRuntime,
	type PendingApproval,
	SUBAGENT_ROLE_TOOLS,
	settledAnswerText,
	waitForSettled,
} from "../src/runtime.ts";

interface RolesFixture {
	dir: string;
	service: HienaService;
	server: Awaited<ReturnType<typeof startServiceServer>>;
	faux: FauxProviderHandle;
	models: MutableModels;
}

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

async function setup(rules: ScopeRule[] = []): Promise<RolesFixture> {
	const dir = mkdtempSync(join(tmpdir(), "hiena-roles-"));
	const paths = resolveHienaPaths(dir);
	createEngagement(paths, "roles-test");
	const engagement = openActiveEngagement(paths);
	if (rules.length > 0) {
		const scope = engagement.currentScope();
		const policy = structuredClone(scope.policy);
		policy.rules = rules;
		policy.network.allowPrivateAddresses = true;
		policy.limits = { requestsPerSecond: 100, perHostPerSecond: 100, maxConcurrent: 4 };
		engagement.commitScope(policy, "roles test rules");
	}
	const service = new HienaService({ paths });
	const server = await startServiceServer(service, paths);
	const faux = fauxProvider();
	const models = createModels();
	models.setProvider(faux.provider);
	cleanupFns.push(async () => {
		await server.close();
		try {
			engagement.close();
		} catch {
			// already closed
		}
		rmSync(dir, { recursive: true, force: true });
	});
	return {
		dir,
		service,
		server,
		faux,
		models,
	};
}

async function openRuntime(
	fixture: RolesFixture,
	approvalTools: () => Promise<string[]> = async () => [],
): Promise<{
	runtime: Awaited<ReturnType<typeof openHienaRuntime>>;
	dbFile: string;
}> {
	const paths = resolveHienaPaths(fixture.dir);
	const engagement = openActiveEngagement(paths);
	const dbFile = join(engagement.dir, "hiena.sqlite");
	engagement.close();
	const runtime = await openHienaRuntime({
		paths,
		engagementDbFile: dbFile,
		models: fixture.models,
		model: { provider: "faux", modelId: "faux-1" },
		approvalTools,
	});
	cleanupFns.push(async () => {
		await runtime.close();
	});
	return { runtime, dbFile };
}

interface ChildSummary {
	id: string;
	tools: string[];
	transcript: string[];
}

function toolDetails<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

async function childConversations(runtime: Awaited<ReturnType<typeof openHienaRuntime>>): Promise<ChildSummary[]> {
	const conversations = await runtime.harness.commit((tx) => tx.scanConversations({}, 20), BACKGROUND_CONTEXT);
	const children: ChildSummary[] = [];
	for (const record of conversations.items) {
		if (record.id === runtime.conversation.id) continue;
		const conversation = await runtime.harness.conversation(record.id, BACKGROUND_CONTEXT);
		if (conversation === undefined) continue;
		const agent = await conversation.agent(BACKGROUND_CONTEXT);
		const page = await conversation.entries({}, 100, undefined, BACKGROUND_CONTEXT);
		const transcript: string[] = [];
		for (const entry of page.items) {
			if (!ToolResultEntry.is(entry)) continue;
			const message = entry.model?.[0];
			if (message?.role !== "toolResult") continue;
			transcript.push(message.content.map((part) => (part.type === "text" ? part.text : "")).join(""));
		}
		children.push({
			id: String(record.id),
			tools: agent.tools.map((tool) => tool.name),
			transcript,
		});
	}
	return children;
}

describe("Durable subagent roles", () => {
	it("configures each child role with its exact tool allowlist and rejects out-of-allowlist calls", async () => {
		const fixture = await setup();
		const { runtime } = await openRuntime(fixture);
		fixture.faux.setResponses([
			// Lead delegates to recon; recon tries browser_open (not allowed) and then answers.
			fauxAssistantMessage(
				[fauxToolCall("subagent", { role: "recon", task: "Recon the target" }, { id: "sub-recon" })],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxToolCall("browser_open", {}, { id: "bad-recon" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage([fauxText("recon answered")]),
			fauxAssistantMessage([fauxText("lead recon done")]),
			// Lead delegates to web; web tries finding_verify (not allowed) and then answers.
			fauxAssistantMessage([fauxToolCall("subagent", { role: "web", task: "Inspect web" }, { id: "sub-web" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage(
				[
					fauxToolCall(
						"finding_verify",
						{ findingId: "fnd_x", flowId: "flw_x", check: { kind: "status", equals: 200 } },
						{ id: "bad-web-verify" },
					),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxText("web answered")]),
			fauxAssistantMessage([fauxText("lead web done")]),
			// Lead delegates to validator; validator calls allowed read tool scope_status.
			fauxAssistantMessage([fauxToolCall("subagent", { role: "validator", task: "Validate" }, { id: "sub-val" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage([fauxToolCall("scope_status", {}, { id: "validator-scope" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage([fauxText("validator answered")]),
			fauxAssistantMessage([fauxText("lead validator done")]),
		]);

		for (const expected of ["lead recon done", "lead web done", "lead validator done"]) {
			const submission = await runtime.conversation.submit(
				{ type: "input", content: "Delegate" },
				BACKGROUND_CONTEXT,
			);
			const settled = await waitForSettled(runtime, submission);
			expect(settled.status).toBe("done");
			if (settled.status === "done" && settled.type === "input") {
				expect(await settledAnswerText(runtime, settled)).toBe(expected);
			}
		}

		const leadAgent = await runtime.conversation.agent(BACKGROUND_CONTEXT);
		const leadTools = leadAgent.tools.map((tool) => tool.name);
		expect(leadTools).toContain("subagent");
		expect(leadTools).toContain("finding_verify");

		const children = await childConversations(runtime);
		expect(children).toHaveLength(3);
		const byRole = new Map<HienaSubagentRole, ChildSummary>();
		for (const role of ["recon", "web", "validator"] as const) {
			const allowlist = [...SUBAGENT_ROLE_TOOLS[role]].sort();
			const match = children.find((child) => JSON.stringify([...child.tools].sort()) === JSON.stringify(allowlist));
			expect(match, `missing conversation for role ${role}`).toBeDefined();
			if (match !== undefined) {
				expect(match.tools).not.toContain("subagent");
				byRole.set(role, match);
			}
		}
		const recon = byRole.get("recon");
		expect(recon?.tools).not.toContain("finding_verify");
		expect(recon?.tools).not.toContain("browser_open");
		expect(recon?.tools).not.toContain("http_send");
		expect(recon?.tools).not.toContain("evidence_save");
		expect(recon?.transcript.some((text) => text.includes("Tool browser_open is not available"))).toBe(true);

		const web = byRole.get("web");
		expect(web?.tools).toContain("browser_open");
		expect(web?.tools).toContain("http_send");
		expect(web?.tools).not.toContain("finding_verify");
		expect(web?.tools).not.toContain("fuzz_batch");
		expect(web?.transcript.some((text) => text.includes("Tool finding_verify is not available"))).toBe(true);

		const validator = byRole.get("validator");
		expect(validator?.tools).toContain("finding_verify");
		expect(validator?.tools).not.toContain("http_send");
		expect(validator?.tools).not.toContain("browser_open");
		expect(validator?.tools).not.toContain("evidence_save");
		expect(validator?.tools).not.toContain("finding_create");

		const audit = fixture.service.engagement().store.listAudit();
		const calledTools = audit.filter((event) => event.action === "tool_call").map((event) => event.detail?.tool);
		expect(calledTools).not.toContain("browser_open");
		expect(calledTools).not.toContain("finding_verify");
		expect(calledTools).toContain("scope_status");
	});

	it("lets the validator role produce verified findings through finding_verify", async () => {
		const server: Server = createServer((req, res) => {
			res.writeHead(200, { "content-type": "application/json" });
			res.end(JSON.stringify({ ok: true, url: req.url }));
		});
		await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
		cleanupFns.push(async () => {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		});
		const address = server.address();
		if (address === null || typeof address === "string") throw new Error("fixture server has no port");
		const port = address.port;
		const fixture = await setup([
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [port],
				paths: ["/"],
				methods: ["GET"],
			},
		]);
		const base = `http://127.0.0.1:${port}`;
		const flowId = toolDetails<{ flowId: string }>(
			await fixture.service.dispatchTool("http_send", {
				method: "GET",
				url: `${base}/check`,
			}),
		).flowId;
		const evidenceId = toolDetails<{ evidenceId: string }>(
			await fixture.service.dispatchTool("evidence_save", {
				title: "Validator evidence",
				note: "fixture",
				flows: [flowId],
			}),
		).evidenceId;
		const findingId = toolDetails<{ findingId: string }>(
			await fixture.service.dispatchTool("finding_create", {
				title: "Validator finding",
				severity: "medium",
				summary: "verify through validator role",
				steps: ["open /check"],
				evidenceIds: [evidenceId],
			}),
		).findingId;
		const { runtime } = await openRuntime(fixture);
		fixture.faux.setResponses([
			fauxAssistantMessage(
				[
					fauxToolCall(
						"subagent",
						{ role: "validator", task: `Verify ${findingId} with ${flowId}` },
						{ id: "sub-verify" },
					),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage(
				[
					fauxToolCall(
						"finding_verify",
						{ findingId, flowId, check: { kind: "status", equals: 200 } },
						{ id: "validator-verify" },
					),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxText("Verified via validator")]),
			fauxAssistantMessage([fauxText("Lead received verification")]),
		]);
		const submission = await runtime.conversation.submit(
			{ type: "input", content: "Verify the finding with the validator" },
			BACKGROUND_CONTEXT,
		);
		const settled = await waitForSettled(runtime, submission);
		expect(settled.status).toBe("done");
		if (settled.status === "done" && settled.type === "input") {
			expect(await settledAnswerText(runtime, settled)).toBe("Lead received verification");
		}
		const verified = fixture.service.engagement().store.getFinding(findingId);
		expect(verified?.status).toBe("verified");
		expect(verified?.validationId).toMatch(/^val_/);
		const audit = fixture.service.engagement().store.listAudit();
		expect(audit.some((event) => event.action === "tool_call" && event.detail?.tool === "finding_verify")).toBe(true);
		const children = await childConversations(runtime);
		expect(children).toHaveLength(1);
		expect(children[0]?.tools).toContain("finding_verify");
	});

	it("applies approval gates to tools called inside subagent conversations", async () => {
		const fixture = await setup();
		const asked: PendingApproval[] = [];
		const { runtime } = await openRuntime(fixture, async () => ["scope_status"]);
		fixture.faux.setResponses([
			fauxAssistantMessage(
				[fauxToolCall("subagent", { role: "recon", task: "Check scope status" }, { id: "sub-approval" })],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxToolCall("scope_status", {}, { id: "child-scope-status" })], {
				stopReason: "toolUse",
			}),
			fauxAssistantMessage([fauxText("Scope was checked")]),
			fauxAssistantMessage([fauxText("Lead done after approval")]),
		]);
		const submission = await runtime.conversation.submit(
			{ type: "input", content: "Have recon check scope" },
			BACKGROUND_CONTEXT,
		);
		const settled = await waitForSettled(runtime, submission, {
			ask: async (request) => {
				asked.push(request);
				return true;
			},
		});
		expect(settled.status).toBe("done");
		if (settled.status === "done" && settled.type === "input") {
			expect(await settledAnswerText(runtime, settled)).toBe("Lead done after approval");
		}
		expect(asked.map((request) => request.tool)).toEqual(["scope_status"]);
		expect(runtime.pendingApprovals.size).toBe(0);
		const children = await childConversations(runtime);
		expect(children).toHaveLength(1);
		expect(children[0]?.transcript.some((text) => text.includes("roles-test"))).toBe(true);
		const audit = fixture.service.engagement().store.listAudit();
		expect(audit.some((event) => event.action === "tool_call" && event.detail?.tool === "scope_status")).toBe(true);
	});

	it("configures the strict runtime root conversation with only Hiena tools plus subagent", async () => {
		const fixture = await setup();
		const paths = resolveHienaPaths(fixture.dir);
		const engagement = openActiveEngagement(paths);
		const dbFile = join(engagement.dir, "hiena.sqlite");
		engagement.close();
		const runtime = await openHienaRuntime({
			paths,
			engagementDbFile: dbFile,
			models: fixture.models,
			model: { provider: "faux", modelId: "faux-1" },
			strict: true,
			approvalTools: async () => [],
		});
		cleanupFns.push(async () => {
			await runtime.close();
		});
		const agent = await runtime.conversation.agent(BACKGROUND_CONTEXT);
		const toolNames = agent.tools.map((tool) => tool.name).sort();
		expect(toolNames).toEqual(["subagent", ...TOOLS.map((tool) => tool.name)].sort());
		expect(toolNames).toContain("sandbox_exec");
		expect(toolNames).not.toContain("bash");
		expect(toolNames).not.toContain("read");
		expect(toolNames).not.toContain("write");
	});
});
