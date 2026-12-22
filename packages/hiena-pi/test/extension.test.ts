import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { ExtensionAPI, ToolDefinition } from "@earendil-works/pi-coding-agent";
import { createEngagement, HienaService, resolveHienaPaths, startServiceServer } from "@pi-hiena/core";
import { afterEach, describe, expect, it, vi } from "vitest";
import hiena, { PI_TOOLS } from "../src/index.ts";

function fakeExtensionApi() {
	const tools = new Map<string, ToolDefinition>();
	const handlers = new Map<string, Array<(event: unknown) => unknown>>();
	const commands = new Map<string, { handler: (args: string, ctx: unknown) => Promise<void> | void }>();
	let activeTools = ["read", "bash", "edit", "write", "scope_status"];
	const pi = {
		registerTool(tool: ToolDefinition) {
			tools.set(tool.name, tool);
		},
		registerCommand(
			name: string,
			options: { description?: string; handler: (args: string, ctx: unknown) => Promise<void> | void },
		) {
			commands.set(name, options);
		},
		on(event: string, handler: (event: unknown) => unknown) {
			const list = handlers.get(event) ?? [];
			list.push(handler);
			handlers.set(event, list);
			return () => {};
		},
		getActiveTools() {
			return [...activeTools];
		},
		setActiveTools(names: string[]) {
			activeTools = [...names];
		},
	} as unknown as ExtensionAPI;
	return {
		pi,
		tools,
		handlers,
		commands,
		activeTools: () => [...activeTools],
	};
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
		expect([...fake.tools.keys()].sort()).toEqual(PI_TOOLS.map((tool) => tool.name).sort());
		expect(fake.tools.size).toBe(35);
		expect(fake.tools.has("scope_add")).toBe(true);
		expect(fake.tools.has("knowledge_grabber")).toBe(true);
		expect(fake.tools.has("browser_hover")).toBe(true);
		expect(fake.tools.has("browser_select")).toBe(true);
		expect(fake.tools.has("browser_history")).toBe(true);
		for (const spec of PI_TOOLS) {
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
		expect(guidelines.join("\n")).toContain("knowledge_grabber");
		expect(guidelines.join("\n")).toContain("creatively");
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

		await service.handleControl("strict_set", { enabled: true });
		const sessionHandlers = fake.handlers.get("session_start") ?? [];
		expect(sessionHandlers).toHaveLength(1);
		await (sessionHandlers[0] as (event: unknown, ctx: unknown) => Promise<void>)({ type: "session_start" }, {});
		expect(fake.activeTools()).toEqual(PI_TOOLS.map((tool) => tool.name));
		expect(fake.activeTools()).not.toContain("bash");
		expect(fake.activeTools()).not.toContain("read");
		expect(fake.activeTools()).not.toContain("write");
		expect(fake.activeTools()).not.toContain("edit");
		expect(fake.activeTools()).toContain("sandbox_exec");
	});

	it("extracts scope targets from the first user prompt after edit confirmation and supports /hiena-scope", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-pi-scope-"));
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "pi-scope-test");
		const service = new HienaService({ paths });
		const server = await startServiceServer(service, paths);
		cleanup.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		const inputHandler = (fake.handlers.get("input") ?? [])[0] as
			| ((event: unknown, ctx: unknown) => Promise<unknown>)
			| undefined;
		expect(inputHandler).toBeDefined();
		let editorCalls = 0;
		let editorPrefill = "";
		let edited = "example.com\n*.example.com";
		let confirmAnswer = false;
		const notifications: Array<{ message: string; type?: string }> = [];
		const ctx = {
			hasUI: true,
			ui: {
				editor: async (_title: string, prefill?: string) => {
					editorCalls += 1;
					editorPrefill = prefill ?? "";
					return edited;
				},
				confirm: async () => confirmAnswer,
				notify: (message: string, type?: string) => {
					notifications.push({ message, type });
				},
			},
		};
		const result = await inputHandler?.(
			{
				type: "input",
				source: "interactive",
				text: "Ada bug bounty. Detail: platform.example. Scope: example.com, *.example.com, https://app.example.com/api",
			},
			ctx,
		);
		expect(result).toEqual({ action: "continue" });
		expect(editorCalls).toBe(1);
		expect(editorPrefill).toContain("example.com");
		expect(editorPrefill).toContain("*.example.com");
		expect(editorPrefill).toContain("https://app.example.com/api");
		const scope = service.engagement().currentScope();
		expect(scope.policy.rules).toEqual([
			{ effect: "allow", hosts: ["example.com"] },
			{ effect: "allow", hosts: ["*.example.com"] },
		]);
		expect(
			service
				.engagement()
				.store.listAudit()
				.some(
					(event) =>
						event.action === "scope_revision_created" &&
						event.actor === "user" &&
						event.detail?.note === "pi: scope from user prompt",
				),
		).toBe(true);
		expect(notifications.some((entry) => entry.message.includes("Hiena scope disimpan"))).toBe(true);

		// Scope already has allow rules: later prompts do not trigger scope extraction again.
		await inputHandler?.(
			{ type: "input", source: "interactive", text: "next prompt https://other.example.com/" },
			ctx,
		);
		expect(editorCalls).toBe(1);

		const command = fake.commands.get("hiena-scope");
		expect(command).toBeDefined();
		edited = "127.0.0.1";
		confirmAnswer = true;
		await command?.handler("127.0.0.1", ctx);
		const afterCommand = service.engagement().currentScope();
		expect(afterCommand.policy.rules).toHaveLength(3);
		expect(afterCommand.policy.rules[2]).toEqual({ effect: "allow", hosts: ["127.0.0.1"] });
		expect(afterCommand.policy.network.allowPrivateAddresses).toBe(true);
		expect(
			service
				.engagement()
				.store.listAudit()
				.some(
					(event) =>
						event.action === "scope_revision_created" &&
						event.actor === "user" &&
						event.detail?.note === "pi: scope command",
				),
		).toBe(true);
		await command?.handler("show", ctx);
		expect(notifications.some((entry) => entry.message.includes("Hiena scope revision"))).toBe(true);
	});

	it("applies Hiena TUI branding and refreshes the header/status after scope changes", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-pi-ui-"));
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "ui-test");
		const service = new HienaService({ paths });
		const server = await startServiceServer(service, paths);
		cleanup.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		const ui = {
			setHeader: vi.fn(),
			setSidePanel: vi.fn(),
			setStatus: vi.fn(),
			setTitle: vi.fn(),
			setWorkingMessage: vi.fn(),
			setHiddenThinkingLabel: vi.fn(),
			editor: vi.fn(async () => "example.com\n*.example.com"),
			confirm: vi.fn(async () => false),
			notify: vi.fn(),
		};
		const ctx = { hasUI: true, mode: "tui", cwd: "/tmp/project-alpha", ui };
		const sessionHandler = (fake.handlers.get("session_start") ?? [])[0] as (
			event: unknown,
			ctx: unknown,
		) => Promise<void>;
		await sessionHandler({ type: "session_start" }, ctx);

		expect(ui.setTitle).toHaveBeenCalledWith("Hiena - project-alpha");
		expect(ui.setWorkingMessage).toHaveBeenCalledWith(expect.stringContaining("Hiena bekerja"));
		expect(ui.setHiddenThinkingLabel).toHaveBeenCalledWith(expect.stringContaining("Hiena"));
		expect(ui.setStatus).toHaveBeenCalledWith("hiena", expect.stringContaining("ui-test"));
		expect(ui.setStatus.mock.calls.at(-1)?.[1]).toContain("scope kosong");
		expect(ui.setHeader).toHaveBeenCalled();

		const fakeTheme = { fg: (_token: string, text: string) => text, bold: (text: string) => text };
		const headerFactory = ui.setHeader.mock.calls.at(-1)?.[0] as unknown as (
			tui: unknown,
			theme: unknown,
		) => { render(width: number): string[] };
		const initialHeader = headerFactory({}, fakeTheme).render(80).join("\n");
		expect(initialHeader).toContain("PI HIENA");
		expect(initialHeader).toContain("▀");
		expect(initialHeader).toContain("engagement ui-test");
		expect(initialHeader).toContain("Scope kosong");
		const compactHeader = headerFactory({}, fakeTheme).render(20).join("\n");
		expect(compactHeader).toContain("PI HIENA");
		expect(compactHeader).not.toContain("▀");

		const command = fake.commands.get("hiena-scope");
		await command?.handler("example.com\n*.example.com", ctx);
		expect(ui.setStatus.mock.calls.at(-1)?.[1]).toContain("2 allow/0 deny");
		expect(ui.setStatus.mock.calls.at(-1)?.[1]).toContain("scope r2");
		const updatedHeaderFactory = ui.setHeader.mock.calls.at(-1)?.[0] as unknown as (
			tui: unknown,
			theme: unknown,
		) => { render(width: number): string[] };
		const updatedHeader = updatedHeaderFactory({}, fakeTheme).render(80).join("\n");
		expect(updatedHeader).toContain("2 allow");
		expect(updatedHeader).not.toContain("Scope kosong");
	});

	it("renders the side panel with session info, scope rules, and live tool activity", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-pi-panel-"));
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "panel-test");
		const service = new HienaService({ paths });
		const server = await startServiceServer(service, paths);
		cleanup.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		const fakeTheme = { fg: (_token: string, text: string) => text, bold: (text: string) => text };
		const fakeTui = { terminal: { rows: 36 }, requestRender: vi.fn() };
		let panel: { render(width: number): string[] } | undefined;
		const ui = {
			setHeader: vi.fn(),
			setSidePanel: vi.fn((factory: unknown) => {
				if (typeof factory === "function") {
					panel = (factory as (tui: unknown, theme: unknown) => { render(width: number): string[] })(
						fakeTui,
						fakeTheme,
					);
				}
			}),
			setStatus: vi.fn(),
			setTitle: vi.fn(),
			setWorkingMessage: vi.fn(),
			setHiddenThinkingLabel: vi.fn(),
			editor: vi.fn(async () => undefined),
			confirm: vi.fn(async () => false),
			notify: vi.fn(),
		};
		const ctx = {
			hasUI: true,
			mode: "tui",
			cwd: "/tmp/project-alpha",
			model: { provider: "openai-codex", id: "gpt-6.1-sol" },
			thinkingLevel: "medium",
			sessionManager: { getSessionId: () => "sess-12345678" },
			ui,
		};
		const sessionHandler = (fake.handlers.get("session_start") ?? [])[0] as (
			event: unknown,
			ctx: unknown,
		) => Promise<void>;
		await sessionHandler({ type: "session_start", reason: "startup" }, ctx);
		expect(panel).toBeDefined();
		const first = panel?.render(44).join("\n") ?? "";
		expect(first).toContain("PI HIENA");
		expect(first).toContain("panel-test");
		expect(first).toContain("SCOPE");
		expect(first).toContain("Scope kosong");
		expect(first).toContain("openai-codex/gpt-6.1-sol");
		expect(first).toContain("/tmp/project-alpha");

		const startHandler = (fake.handlers.get("tool_execution_start") ?? [])[0] as (
			event: unknown,
			ctx: unknown,
		) => void;
		const endHandler = (fake.handlers.get("tool_execution_end") ?? [])[0] as (event: unknown, ctx: unknown) => void;
		startHandler(
			{
				type: "tool_execution_start",
				toolCallId: "call-1",
				toolName: "http_send",
				args: { method: "POST", url: "https://example.com/api/x", headers: [["Authorization", "secret-token"]] },
			},
			ctx,
		);
		endHandler(
			{ type: "tool_execution_end", toolCallId: "call-1", toolName: "http_send", isError: false, durationMs: 42 },
			ctx,
		);
		expect(fakeTui.requestRender).toHaveBeenCalled();
		const afterTool = panel?.render(44).join("\n") ?? "";
		expect(afterTool).toContain("✓");
		expect(afterTool).toContain("POST");
		expect(afterTool).toContain("example.com/api/x");
		expect(afterTool).toContain("42ms");
		expect(afterTool).not.toContain("secret-token");

		const command = fake.commands.get("hiena-scope");
		await command?.handler("example.com", ctx);
		const afterScope = panel?.render(44).join("\n") ?? "";
		expect(afterScope).toContain("ALLOW");
		expect(afterScope).toContain("ANY");
		expect(afterScope).toContain("example.com");
	});

	it("scope_add requires explicit user confirmation and records approved scope changes as user actions", async () => {
		const dir = mkdtempSync(join(tmpdir(), "hiena-pi-scope-add-"));
		vi.stubEnv("HIENA_HOME", dir);
		vi.stubEnv("HIENA_ENGAGEMENT", "");
		const paths = resolveHienaPaths(dir);
		createEngagement(paths, "scope-add-test");
		const service = new HienaService({ paths });
		await service.refreshEngagement();
		const server = await startServiceServer(service, paths);
		cleanup.push(async () => {
			await server.close();
			rmSync(dir, { recursive: true, force: true });
		});
		const fake = fakeExtensionApi();
		hiena(fake.pi);
		const scopeAdd = fake.tools.get("scope_add");
		if (scopeAdd === undefined) throw new Error("scope_add not registered");
		const confirm = vi.fn();
		const notify = vi.fn();
		const ctx = {
			hasUI: true,
			mode: "print",
			cwd: "/tmp",
			ui: { confirm, notify },
		};

		// Missing interactive UI: no scope mutation.
		const noUi = await scopeAdd.execute("scope-no-ui", { targets: ["example.com"] }, undefined, undefined, {
			...ctx,
			hasUI: false,
		} as never);
		expect(noUi.isError).toBe(true);
		expect(service.engagement().currentScope().policy.rules).toHaveLength(0);

		// User denies: no scope mutation and scope revision is unchanged.
		confirm.mockResolvedValueOnce(false);
		const denied = await scopeAdd.execute(
			"scope-denied",
			{ targets: ["example.com"] },
			undefined,
			undefined,
			ctx as never,
		);
		expect(denied.isError).toBe(true);
		expect(confirm).toHaveBeenCalledTimes(1);
		expect(service.engagement().currentScope().revision).toBe(1);
		expect(service.engagement().currentScope().policy.rules).toHaveLength(0);

		// User approves: rules are committed through the user-only control action and audited as user.
		confirm.mockResolvedValueOnce(true);
		const approved = await scopeAdd.execute(
			"scope-approved",
			{ targets: ["juice-shop.herokuapp.com"], reason: "authorized practice target" },
			undefined,
			undefined,
			ctx as never,
		);
		expect(approved.isError).toBeUndefined();
		expect(confirm).toHaveBeenCalledTimes(2);
		expect(notify.mock.calls.some((call) => String(call[0]).includes("Hiena scope disimpan"))).toBe(true);
		expect(service.engagement().currentScope().policy.rules).toContainEqual({
			effect: "allow",
			hosts: ["juice-shop.herokuapp.com"],
		});
		const audit = service.engagement().store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.action === "scope_revision_created" &&
					event.actor === "user" &&
					event.detail?.note === "pi: model scope request approved by user",
			),
		).toBe(true);
	});
});
