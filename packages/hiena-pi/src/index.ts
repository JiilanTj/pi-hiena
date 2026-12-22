// Pi extension registering Hiena tools; all policy and storage lives in the Hiena service.

import type { ExtensionAPI, ExtensionContext, ExtensionToolContext } from "@earendil-works/pi-coding-agent";
import {
	callServiceTool,
	controlService,
	extractScopeTargetsFromText,
	formatToolError,
	type JsonValue,
	parseScopeSpecs,
	splitScopeInput,
	type ToolContent,
} from "@pi-hiena/core";
import { Type } from "typebox";
import { formatToolAction } from "./side-panel.ts";
import { HIENA_INSTRUCTIONS, PI_TOOLS, SCOPE_ADD_TOOL, TOOLS } from "./tools.ts";
import {
	applyHienaUi,
	type HienaScopeSummary,
	type HienaUiContext,
	type HienaUiState,
	syncHienaUiContext,
} from "./ui.ts";

async function getScopeSummary(): Promise<HienaScopeSummary> {
	return (await controlService("scope_get", { timeoutMs: 5000 })) as unknown as HienaScopeSummary;
}

async function refreshHienaUi(ctx: HienaUiContext, state: HienaUiState): Promise<() => void> {
	const [scope, strict] = await Promise.allSettled([
		getScopeSummary(),
		controlService("strict_get", { timeoutMs: 5000 }) as Promise<{ enabled?: unknown }>,
	]);
	if (scope.status === "fulfilled") state.scope = scope.value;
	if (strict.status === "fulfilled") state.strict = strict.value.enabled === true;
	return applyHienaUi(ctx, state);
}

async function saveScopeSpecs(specs: string[], note: string, ctx: Pick<ExtensionContext, "ui">): Promise<boolean> {
	let parsed: ReturnType<typeof parseScopeSpecs>;
	try {
		parsed = parseScopeSpecs(specs);
	} catch (error) {
		ctx.ui.notify(`Hiena scope tidak valid: ${error instanceof Error ? error.message : String(error)}`, "error");
		return false;
	}
	let allowPrivate = false;
	if (parsed.hasPrivateHost) {
		try {
			const scope = await getScopeSummary();
			if (!scope.policy.network.allowPrivateAddresses) {
				allowPrivate = await ctx.ui.confirm(
					"Hiena: target lokal/private",
					"Scope berisi host lokal/private. Aktifkan allowPrivateAddresses untuk engagement ini?",
				);
			}
		} catch {
			// ignore lookup errors; scope add still validates below
		}
	}
	try {
		const saved = (await controlService("scope_add_allow", {
			args: { specs, allowPrivate, note },
			timeoutMs: 10_000,
		})) as unknown as { revision: number; rulesAdded: number; hasPrivateHost: boolean };
		ctx.ui.notify(`Hiena scope disimpan: ${saved.rulesAdded} rule, revision ${saved.revision}`, "info");
		if (saved.hasPrivateHost && !allowPrivate) {
			ctx.ui.notify(
				"Host lokal/private terdeteksi tetapi allowPrivateAddresses mati; jalankan `hiena scope allow-private on` bila perlu.",
				"warning",
			);
		}
		return true;
	} catch (error) {
		ctx.ui.notify(`Gagal menyimpan scope: ${error instanceof Error ? error.message : String(error)}`, "error");
		return false;
	}
}

/** Pi extension entry point. */
export default function hiena(pi: ExtensionAPI): void {
	const uiState: HienaUiState = { startedAt: Date.now(), busy: false, actions: [] };
	let requestUiRender: () => void = () => {};
	pi.on("before_agent_start", (event) => {
		const guidelines = event.systemPromptOptions.promptGuidelines;
		if (guidelines !== undefined && !guidelines.includes(HIENA_INSTRUCTIONS)) guidelines.push(HIENA_INSTRUCTIONS);
	});
	pi.on("session_start", async (_event, ctx) => {
		uiState.actions = [];
		uiState.startedAt = Date.now();
		uiState.busy = false;
		requestUiRender = await refreshHienaUi(ctx, uiState);
		if (uiState.strict === true) {
			// Strict profile: expose only Hiena tools (no built-in bash/read/write/edit/MCP tools).
			pi.setActiveTools(PI_TOOLS.map((tool) => tool.name));
		}
	});
	pi.on("agent_start", () => {
		uiState.busy = true;
		requestUiRender();
	});
	pi.on("agent_end", () => {
		uiState.busy = false;
		requestUiRender();
	});
	pi.on("model_select", (event, ctx) => {
		syncHienaUiContext(ctx, uiState);
		uiState.modelProvider = event.model.provider;
		uiState.modelId = event.model.id;
		requestUiRender();
	});
	pi.on("thinking_level_select", (event) => {
		uiState.thinkingLevel = event.level;
		requestUiRender();
	});
	pi.on("tool_execution_start", (event) => {
		const action = formatToolAction(event.toolName, event.args);
		uiState.actions.push({
			toolCallId: event.toolCallId,
			toolName: event.toolName,
			label: action.label,
			summary: action.summary,
			status: "running",
			startedAt: Date.now(),
		});
		if (uiState.actions.length > 80) uiState.actions.splice(0, uiState.actions.length - 80);
		requestUiRender();
	});
	pi.on("tool_execution_end", (event) => {
		const action = uiState.actions.findLast((entry) => entry.toolCallId === event.toolCallId);
		if (action !== undefined) {
			action.status = event.isError ? "error" : "ok";
			action.durationMs = event.durationMs ?? Math.max(0, Date.now() - action.startedAt);
		}
		requestUiRender();
	});
	pi.on("input", async (event, ctx) => {
		if (event.source === "extension" || !ctx.hasUI || event.text.startsWith("/")) {
			return { action: "continue" };
		}
		let scope: HienaScopeSummary;
		try {
			scope = await getScopeSummary();
		} catch {
			return { action: "continue" };
		}
		if (scope.policy.rules.some((rule) => rule.effect === "allow")) {
			return { action: "continue" };
		}
		const candidates = extractScopeTargetsFromText(event.text);
		if (candidates.length === 0) {
			return { action: "continue" };
		}
		const edited = await ctx.ui.editor(
			"Hiena: target scope terdeteksi. Edit allow targets (satu per baris: host, *.host, https://host[:port]/path), lalu simpan:",
			candidates.join("\n"),
		);
		if (edited === undefined) return { action: "continue" };
		const specs = splitScopeInput(edited);
		if (specs.length === 0) return { action: "continue" };
		if (await saveScopeSpecs(specs, "pi: scope from user prompt", ctx)) {
			requestUiRender = await refreshHienaUi(ctx, uiState);
		}
		return { action: "continue" };
	});
	pi.registerCommand("hiena-scope", {
		description: "Tampilkan scope Hiena atau tambah allow target (host, *.host, https://host[:port]/path)",
		handler: async (args, ctx) => {
			const trimmed = args.trim();
			if (trimmed === "" || trimmed === "show") {
				try {
					const scope = await getScopeSummary();
					const allow = scope.policy.rules.filter((rule) => rule.effect === "allow").length;
					const deny = scope.policy.rules.length - allow;
					ctx.ui.notify(
						`Hiena scope revision ${scope.revision}: ${allow} allow, ${deny} deny${
							scope.policy.network.allowPrivateAddresses ? ", private addresses allowed" : ""
						}`,
						"info",
					);
				} catch (error) {
					ctx.ui.notify(`Gagal membaca scope: ${error instanceof Error ? error.message : String(error)}`, "error");
				}
				return;
			}
			if (await saveScopeSpecs(splitScopeInput(trimmed), "pi: scope command", ctx)) {
				requestUiRender = await refreshHienaUi(ctx, uiState);
			}
		},
	});
	const runScopeAdd = async (
		params: unknown,
		signal: AbortSignal | undefined,
		ctx: ExtensionToolContext,
	): Promise<{
		content: Array<{ type: "text"; text: string }>;
		details: JsonValue;
		structuredContent: JsonValue;
		isError?: boolean;
	}> => {
		const scopeAddError = (code: string, message: string, extra: Record<string, unknown> = {}) => {
			const details = { code, message, ...extra } as JsonValue;
			return {
				content: [{ type: "text" as const, text: formatToolError(code, message) }],
				details,
				structuredContent: details,
				isError: true,
			};
		};
		const record =
			typeof params === "object" && params !== null && !Array.isArray(params)
				? (params as Record<string, unknown>)
				: null;
		const rawTargets = record?.targets;
		if (
			!Array.isArray(rawTargets) ||
			rawTargets.length === 0 ||
			rawTargets.length > 50 ||
			rawTargets.some((entry) => typeof entry !== "string")
		) {
			return scopeAddError("invalid_arguments", "targets must be a non-empty array of up to 50 strings");
		}
		const targets = rawTargets.map((entry) => (entry as string).trim()).filter((entry) => entry !== "");
		if (targets.length === 0) return scopeAddError("invalid_arguments", "No scope targets provided");
		const reason = typeof record?.reason === "string" ? record.reason.trim().slice(0, 300) : "";
		let parsed: ReturnType<typeof parseScopeSpecs>;
		try {
			parsed = parseScopeSpecs(targets);
		} catch (error) {
			return scopeAddError("invalid_arguments", error instanceof Error ? error.message : String(error));
		}
		if (!ctx.hasUI) {
			return scopeAddError(
				"invalid_arguments",
				"scope_add requires interactive user confirmation; use /hiena-scope <targets> or `hiena scope add` instead",
			);
		}
		const message = [
			"Model meminta menambahkan target berikut ke scope engagement aktif:",
			"",
			...targets.map((target) => `- ${target}`),
			...(reason === "" ? [] : ["", `Alasan: ${reason}`]),
			"",
			"Setujui? Tidak ada perubahan scope bila ditolak.",
		].join("\n");
		const approved = await ctx.ui.confirm(
			"Hiena: tambah scope?",
			message,
			signal === undefined ? undefined : { signal },
		);
		if (!approved) {
			const messageText = "Scope addition denied by user; no rules were added.";
			const details = {
				code: "scope_denied",
				message: messageText,
				approved: false,
				rulesAdded: 0,
				targets,
			} as JsonValue;
			return {
				content: [{ type: "text" as const, text: formatToolError("scope_denied", messageText) }],
				details,
				structuredContent: details,
				isError: true,
			};
		}
		const saved = await saveScopeSpecs(targets, "pi: model scope request approved by user", ctx);
		if (!saved) return scopeAddError("internal", "Scope change was not saved");
		requestUiRender = await refreshHienaUi(ctx, uiState);
		let scope: HienaScopeSummary;
		try {
			scope = await getScopeSummary();
		} catch (error) {
			return scopeAddError("internal", error instanceof Error ? error.message : String(error));
		}
		const details = {
			approved: true,
			targets,
			rulesAdded: parsed.rules.length,
			scopeRevision: scope.revision,
			hasPrivateHost: parsed.hasPrivateHost,
		} as JsonValue;
		return {
			content: [{ type: "text" as const, text: JSON.stringify(details) }],
			details,
			structuredContent: details,
		};
	};

	for (const spec of PI_TOOLS) {
		pi.registerTool({
			name: spec.name,
			label: spec.label,
			description: spec.description,
			parameters: spec.parameters,
			outputSchema: Type.Any(),
			...(spec.guidelines === undefined ? {} : { promptGuidelines: spec.guidelines }),
			promptSnippet: spec.description.split(".")[0],
			execute: async (toolCallId, params, signal, _onUpdate, ctx) => {
				if (spec.name === SCOPE_ADD_TOOL.name) return await runScopeAdd(params, signal, ctx);
				const outcome = await callServiceTool(spec.name, params, {
					...(signal === undefined ? {} : { signal }),
					toolCallId,
				});
				if (outcome.ok) {
					return {
						content: outcome.content.map((part) => mapContent(part)),
						details: outcome.details,
						structuredContent: outcome.details,
					};
				}
				return {
					content: [{ type: "text" as const, text: formatToolError(outcome.error.code, outcome.error.message) }],
					details: toJsonValue({
						code: outcome.error.code,
						message: outcome.error.message,
						...(outcome.error.details === undefined ? {} : { details: outcome.error.details }),
					}),
					isError: true,
				};
			},
		});
	}
}

function mapContent(
	part: ToolContent,
): { type: "text"; text: string } | { type: "image"; data: string; mimeType: string } {
	if (part.type === "image") return { type: "image", data: part.data, mimeType: part.mimeType };
	return { type: "text", text: part.text };
}

// Serialization boundary: the service only emits JSON-serializable detail objects.
function toJsonValue(value: Record<string, unknown>): JsonValue {
	return value as JsonValue;
}

export { PI_TOOLS, SCOPE_ADD_TOOL, TOOLS };
