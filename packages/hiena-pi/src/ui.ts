// Hiena TUI branding: custom header, footer status, title, and working labels for the Pi extension.

import { basename } from "node:path";
import type { ExtensionContext, Theme } from "@earendil-works/pi-coding-agent";

export interface HienaScopeSummary {
	engagement?: { id: string; name: string };
	revision: number;
	policy: {
		rules: Array<{ effect: string }>;
		network: { allowPrivateAddresses: boolean };
	};
}

export interface HienaUiState {
	scope?: HienaScopeSummary;
	strict?: boolean;
}

export interface HienaUiContext {
	hasUI: boolean;
	mode: ExtensionContext["mode"];
	cwd: string;
	ui: Pick<
		ExtensionContext["ui"],
		"setHeader" | "setStatus" | "setTitle" | "setWorkingMessage" | "setHiddenThinkingLabel"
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

/** Renders the Hiena startup header lines. Pure so the component re-renders against the live theme. */
export function formatHienaHeaderLines(theme: Theme, state: HienaUiState): string[] {
	const mark = `${theme.fg("accent", "▚")}${theme.fg("warning", "▚")}`;
	const lines = [
		` ${mark} ${theme.bold(theme.fg("accent", "HIENA"))} ${theme.fg("muted", "scoped bug-hunting harness")}`,
	];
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

	render(_width: number): string[] {
		return formatHienaHeaderLines(this.theme, this.state);
	}
}

/** Applies Hiena branding and status to an interactive Pi session; no-op outside TUI mode. */
export function applyHienaUi(ctx: HienaUiContext, state: HienaUiState): void {
	if (!ctx.hasUI || ctx.mode !== "tui") return;
	ctx.ui.setHeader((_tui, theme) => new HienaHeader(theme, state));
	ctx.ui.setStatus("hiena", formatHienaFooterStatus(state));
	ctx.ui.setTitle(`Hiena - ${basename(ctx.cwd)}`);
	ctx.ui.setWorkingMessage("Hiena bekerja... (esc untuk berhenti)");
	ctx.ui.setHiddenThinkingLabel("Hiena berpikir...");
}
