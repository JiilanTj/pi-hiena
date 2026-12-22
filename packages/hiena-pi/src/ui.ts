// Hiena TUI branding: custom header, right side panel, footer status, title, and working labels.

import { basename } from "node:path";
import type { ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";
import { HIENA_LOGO_ANSI_LINES } from "./logo.ts";
import { HienaSidePanel } from "./side-panel.ts";

export interface HienaScopeRule {
	effect: string;
	hosts?: string[];
	schemes?: string[];
	ports?: number[];
	paths?: string[];
	methods?: string[];
}

export interface HienaScopeSummary {
	engagement?: { id: string; name: string };
	revision: number;
	policy: {
		rules: HienaScopeRule[];
		network: { allowPrivateAddresses: boolean };
		limits?: {
			requestsPerSecond: number;
			perHostPerSecond: number;
			maxConcurrent: number;
		};
	};
}

export type HienaActionStatus = "running" | "ok" | "error";

export interface HienaToolAction {
	toolCallId: string;
	toolName: string;
	label: string;
	summary: string;
	status: HienaActionStatus;
	startedAt: number;
	durationMs?: number;
}

export interface HienaUiState {
	scope?: HienaScopeSummary;
	strict?: boolean;
	cwd?: string;
	modelProvider?: string;
	modelId?: string;
	thinkingLevel?: string;
	sessionId?: string;
	startedAt: number;
	busy: boolean;
	actions: HienaToolAction[];
}

export interface HienaUiContext {
	hasUI: boolean;
	mode: ExtensionContext["mode"];
	cwd: string;
	model?: ExtensionContext["model"];
	thinkingLevel?: ExtensionContext["thinkingLevel"];
	sessionManager?: Pick<ExtensionContext["sessionManager"], "getSessionId">;
	ui: Pick<
		ExtensionContext["ui"],
		"setHeader" | "setSidePanel" | "setStatus" | "setTitle" | "setWorkingMessage" | "setHiddenThinkingLabel"
	>;
}

function countRules(scope: HienaScopeSummary): { allow: number; deny: number } {
	let allow = 0;
	let deny = 0;
	for (const rule of scope.policy.rules) {
		if (rule.effect === "allow") allow += 1;
		else deny += 1;
	}
	return { allow, deny };
}

function shorten(value: string, max: number): string {
	return value.length <= max ? value : `${value.slice(0, max - 1)}…`;
}

/** Copies model/session metadata from the live extension context into the panel state. */
export function syncHienaUiContext(ctx: HienaUiContext, state: HienaUiState): void {
	state.cwd = ctx.cwd;
	state.modelProvider = ctx.model?.provider;
	state.modelId = ctx.model?.id;
	state.thinkingLevel = ctx.thinkingLevel;
	state.sessionId = ctx.sessionManager?.getSessionId?.();
}

/** Renders the Hiena startup header lines. Pure so the component re-renders against the live theme. */
export function formatHienaHeaderLines(theme: Theme, state: HienaUiState): string[] {
	const lines = [` ${theme.bold(theme.fg("accent", "PI HIENA"))} ${theme.fg("muted", "scoped bug-hunting harness")}`];
	const scope = state.scope;
	if (scope === undefined) {
		lines.push(` ${theme.fg("dim", "menghubungkan ke Hiena service...")}`);
		lines.push(` ${theme.fg("dim", "/hiena-scope scope · /model model · /login provider · /exit keluar")}`);
		return lines;
	}
	const { allow, deny } = countRules(scope);
	const name = shorten(scope.engagement?.name ?? "?", 28);
	const parts = [
		theme.fg("muted", `engagement ${name}`),
		theme.fg("accent", `scope r${scope.revision}`),
		theme.fg(allow > 0 ? "text" : "warning", `${allow} allow`),
		theme.fg(deny > 0 ? "text" : "muted", `${deny} deny`),
	];
	if (scope.policy.network.allowPrivateAddresses) parts.push(theme.fg("warning", "private allowed"));
	if (state.strict === true) parts.push(theme.fg("success", "strict"));
	lines.push(` ${parts.join(theme.fg("dim", " · "))}`);
	if (allow === 0) {
		lines.push(
			` ${theme.fg("warning", "Scope kosong (default-deny).")} ${theme.fg("muted", "Tempel brief atau /hiena-scope <target>.")}`,
		);
	} else {
		lines.push(` ${theme.fg("dim", "/hiena-scope scope · /model model · /login provider · /exit keluar")}`);
	}
	return lines;
}

/** One-line footer status summarizing the active Hiena engagement and scope. */
export function formatHienaFooterStatus(state: HienaUiState): string {
	const scope = state.scope;
	if (scope === undefined) return "Hiena · service belum terhubung";
	const { allow, deny } = countRules(scope);
	const name = shorten(scope.engagement?.name ?? "?", 24);
	const parts = [
		"Hiena",
		name,
		allow === 0 ? "scope kosong" : `scope r${scope.revision}`,
		`${allow} allow/${deny} deny`,
	];
	if (scope.policy.network.allowPrivateAddresses) parts.push("private");
	if (state.strict === true) parts.push("strict");
	return parts.join(" · ");
}

export class HienaHeader {
	private readonly theme: Theme;
	private readonly state: HienaUiState;

	constructor(theme: Theme, state: HienaUiState) {
		this.theme = theme;
		this.state = state;
	}

	invalidate(): void {
		// Rendered on demand from live theme and state.
	}

	dispose(): void {
		// No resources.
	}

	render(width: number): string[] {
		const textLines = formatHienaHeaderLines(this.theme, this.state);
		if (width < 28) return textLines;
		return [...HIENA_LOGO_ANSI_LINES.map((line) => ` ${line}`), ...textLines];
	}
}

/**
 * Applies Hiena branding and status to an interactive Pi session; no-op outside TUI mode.
 * Returns a callback that requests a repaint after the extension updates state.
 */
export function applyHienaUi(ctx: HienaUiContext, state: HienaUiState): () => void {
	if (!ctx.hasUI || ctx.mode !== "tui") return () => {};
	syncHienaUiContext(ctx, state);
	ctx.ui.setHeader((_tui, theme) => new HienaHeader(theme, state));
	let requestRender = () => {};
	ctx.ui.setSidePanel((tui, theme) => {
		requestRender = () => tui.requestRender();
		return new HienaSidePanel(theme, state, () => tui.terminal.rows);
	});
	ctx.ui.setStatus("hiena", formatHienaFooterStatus(state));
	ctx.ui.setTitle(`Hiena - ${basename(ctx.cwd)}`);
	ctx.ui.setWorkingMessage("Hiena bekerja... (esc untuk berhenti)");
	ctx.ui.setHiddenThinkingLabel("Hiena berpikir...");
	return () => requestRender();
}
