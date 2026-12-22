import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { createEngagement, HienaService, resolveHienaPaths, startServiceServer } from "@pi-hiena/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import hiena, { TOOLS } from "../src/index.ts";

function fakeExtensionApi() {
	const tools = new Map<string, ToolDefinition>();
	const handlers = new Map<string, Array<(event: unknown) => unknown>>();
	const pi = {
		registerTool(tool: ToolDefinition) {
			tools.set(tool.name, tool);
		},
		on(event: string, handler: (event: unknown) => unknown) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
	} as unknown as ExtensionAPI;
	return { pi, tools, handlers };
}

let cleanup: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanup.reverse()) await fn();
	cleanup = [];
});

describe("hiena-pi extension", () => {
	it("registers the phase 1 tool set with schemas and prompt guidance", () => {
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		expect([...fake.tools.keys()].sort()).toEqual(TOOLS.map((tool) => tool.name).sort());
		expect(fake.tools.size).toBe(27);
		for (const spec of TOOLS) {
			const registered = fake.tools.get(spec.name);
			expect(registered?.parameters, spec.name).toBeDefined();
			expect(registered?.outputSchema, spec.name).toBeDefined();
			expect(registered?.description.length, spec.name).toBeGreaterThan(0);
		}
		const beforeHandlers = fake.handlers.get("before_agent_start") ?? [];
		expect(beforeHandlers).toHaveLength(1);
		const guidelines: string[] = [];
		(beforeHandlers[0] as (event: unknown) => unknown)({
			type: "before_agent_start",
			systemPrompt: "",
			systemPromptOptions: { promptGuidelines: guidelines },
		});
		expect(guidelines.join("\n")).toContain("Hiena enforces engagement scope");
	});

	it("forwards tool calls to the service and returns structured content or errors", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-pi-test-"));
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		const created = createEngagement(paths, "pi-test");
		const service = new HienaService({ paths });
		const server = await startServiceServer(service, paths);
		cleanup.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		const scopeStatus = fake.tools.get("scope_status");
		if (scopeStatus === undefined) throw new Error("scope_status not registered");
		const result = await scopeStatus.execute("call-1", {}, undefined, undefined, {} as never);
		expect(result.isError).toBeUndefined();
		const details = result.details as unknown as { engagement: { id: string; name: string } };
		expect(details.engagement).toEqual({ id: created.id, name: "pi-test" });
		expect(result.structuredContent).toEqual(result.details);
		const text = result.content[0];
		expect(text?.type === "text" ? text.text : "").toContain("pi-test");

		const bad = await scopeStatus.execute("call-2", { bogus: true }, undefined, undefined, {} as never);
		expect(bad.isError).toBe(true);
		const errorText = bad.content[0];
		expect(errorText?.type === "text" ? errorText.text : "").toMatch(/^Error \[invalid_arguments\]:/);
		expect((bad.details as { code?: string }).code).toBe("invalid_arguments");
		const audit = service.engagement().store.listAudit();
		const callAudit = audit.find((event) => event.toolCallId === "call-1");
		expect(callAudit?.action).toBe("tool_call");
	});
});
