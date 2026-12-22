// Right-hand Hiena side panel: session info, scope targets, and live tool activity.

import { homedir } from "node:os";
import type { Theme } from "@earendil-works/pi-coding-agent";
import type { HienaScopeRule, HienaToolAction, HienaUiState } from "./ui.ts";

type Style = (text: string) => string;

interface Segment {
	text: string;
	style?: Style;
}

interface ToolSummary {
	label: string;
	summary: string;
}

function truncatePlain(text: string, width: number): string {
	if (text.length <= width) return text;
	if (width <= 1) return width === 1 ? "…" : "";
	return `${text.slice(0, width - 1)}…`;
}

function fitSegments(segments: Segment[], width: number): string {
	let used = 0;
	let out = "";
	for (const segment of segments) {
		if (used >= width) break;
		const text = truncatePlain(segment.text, width - used);
		if (text === "") continue;
		out += segment.style ? segment.style(text) : text;
		used += text.length;
	}
	return out + " ".repeat(Math.max(0, width - used));
}

function wrapPlain(text: string, width: number): string[] {
	const words = text
		.trim()
		.split(/\s+/)
		.filter((word) => word !== "");
	const lines: string[] = [];
	let current = "";
	for (const word of words) {
		if (current === "") {
			current = word;
			continue;
		}
		if (current.length + 1 + word.length <= width) {
			current = `${current} ${word}`;
			continue;
		}
		lines.push(current);
		current = word;
	}
	if (current !== "") lines.push(current);
	return lines;
}

function pushWrapped(rows: Segment[][], text: string, width: number, indent: string, style?: Style): void {
	const innerWidth = Math.max(1, width - indent.length);
	for (const line of wrapPlain(text, innerWidth)) {
		rows.push([{ text: `${indent}${truncatePlain(line, innerWidth)}`, style }]);
	}
}

function recordAt(value: unknown, key: string): unknown {
	if (typeof value !== "object" || value === null) return undefined;
	return (value as Record<string, unknown>)[key];
}

function stringAt(value: unknown, key: string): string | undefined {
	const found = recordAt(value, key);
	return typeof found === "string" && found.trim() !== "" ? found.trim() : undefined;
}

function numberAt(value: unknown, key: string): number | undefined {
	const found = recordAt(value, key);
	return typeof found === "number" && Number.isFinite(found) ? found : undefined;
}

function compactUrl(value: string | undefined): string {
	if (value === undefined) return "";
	return value.replace(/^https?:\/\//i, "").replace(/\/$/, "");
}

function firstLine(value: string | undefined, max = 32): string {
	if (value === undefined) return "";
	const line = value.split(/\r?\n/, 1)[0] ?? "";
	return truncatePlain(line.trim(), max);
}

function filterSummary(filter: unknown): string {
	const hosts = recordAt(filter, "hosts");
	const hostText = Array.isArray(hosts)
		? hosts.filter((entry): entry is string => typeof entry === "string").join(",")
		: undefined;
	const parts = [
		stringAt(filter, "method"),
		hostText,
		stringAt(filter, "source"),
		stringAt(filter, "urlText"),
		stringAt(filter, "status") ?? stringAt(filter, "statusMin"),
	].filter((part): part is string => part !== undefined && part !== "");
	return parts.join(" ");
}

/** Maps a tool call to a short panel label and a safe, non-secret argument summary. */
export function formatToolAction(toolName: string, args: unknown): ToolSummary {
	switch (toolName) {
		case "scope_status":
			return { label: "SCOPE", summary: "baca scope" };
		case "scope_add": {
			const targets = recordAt(args, "targets");
			const list = Array.isArray(targets)
				? targets.filter((entry): entry is string => typeof entry === "string")
				: [];
			return {
				label: "SCOPE",
				summary: list.length === 0 ? "minta tambah scope" : list.slice(0, 2).join(", "),
			};
		}
		case "knowledge_grabber": {
			const pkg = recordAt(args, "package");
			const source = stringAt(args, "source");
			const target = stringAt(args, "id") ?? stringAt(args, "query") ?? stringAt(pkg, "name") ?? "";
			return {
				label: "KNOWLEDGE",
				summary:
					[source !== undefined && source !== "all" ? source : undefined, target].filter(Boolean).join(" ") ||
					"riset",
			};
		}
		case "http_send":
			return {
				label: (stringAt(args, "method") ?? "HTTP").toUpperCase(),
				summary: compactUrl(stringAt(args, "url")),
			};
		case "browser_open":
			return { label: "BROWSER", summary: compactUrl(stringAt(args, "url")) || "buka tab" };
		case "browser_tabs":
			return { label: "TABS", summary: "daftar tab" };
		case "browser_navigate":
			return {
				label: "NAVIGATE",
				summary: [stringAt(args, "tab"), compactUrl(stringAt(args, "url"))].filter(Boolean).join(" "),
			};
		case "browser_snapshot":
			return { label: "SNAPSHOT", summary: stringAt(args, "tab") ?? "" };
		case "browser_click":
			return {
				label: "CLICK",
				summary: [stringAt(args, "tab"), stringAt(args, "ref")].filter(Boolean).join(" "),
			};
		case "browser_hover":
			return {
				label: "HOVER",
				summary: [stringAt(args, "tab"), stringAt(args, "ref")].filter(Boolean).join(" "),
			};
		case "browser_type":
			return {
				label: "TYPE",
				summary: [stringAt(args, "tab"), stringAt(args, "ref")].filter(Boolean).join(" "),
			};
		case "browser_select":
			return {
				label: "SELECT",
				summary: [stringAt(args, "tab"), stringAt(args, "ref")].filter(Boolean).join(" "),
			};
		case "browser_press":
			return {
				label: "KEY",
				summary: [stringAt(args, "tab"), stringAt(args, "key")].filter(Boolean).join(" "),
			};
		case "browser_scroll":
			return {
				label: "SCROLL",
				summary: [stringAt(args, "tab"), stringAt(args, "direction")].filter(Boolean).join(" "),
			};
		case "browser_wait":
			return {
				label: "WAIT",
				summary: [stringAt(args, "tab"), stringAt(recordAt(args, "for"), "kind")].filter(Boolean).join(" "),
			};
		case "browser_screenshot":
			return { label: "SHOT", summary: stringAt(args, "tab") ?? "" };
		case "browser_console":
			return { label: "CONSOLE", summary: stringAt(args, "tab") ?? "" };
		case "browser_history":
			return {
				label: "HISTORY",
				summary: [stringAt(args, "tab"), stringAt(args, "action")].filter(Boolean).join(" "),
			};
		case "browser_close":
			return { label: "CLOSE", summary: stringAt(args, "tab") ?? "" };
		case "flow_search":
			return { label: "FLOWS", summary: filterSummary(recordAt(args, "filter")) || "cari flow" };
		case "flow_get":
			return { label: "FLOW", summary: stringAt(args, "flowId") ?? "" };
		case "flow_replay":
			return {
				label: "REPLAY",
				summary: [stringAt(args, "flowId"), stringAt(recordAt(args, "overrides"), "method")]
					.filter(Boolean)
					.join(" "),
			};
		case "flow_diff":
			return {
				label: "DIFF",
				summary: [stringAt(args, "a"), stringAt(args, "b")].filter(Boolean).join(" vs "),
			};
		case "flow_messages":
			return { label: "WS", summary: stringAt(args, "flowId") ?? "" };
		case "proxy_status":
			return { label: "PROXY", summary: "status" };
		case "evidence_save":
			return {
				label: "EVIDENCE",
				summary: stringAt(args, "title") ?? "simpan",
			};
		case "evidence_list":
			return {
				label: "EVIDENCE",
				summary: [stringAt(args, "findingId"), stringAt(args, "flowId")].filter(Boolean).join(" "),
			};
		case "finding_create":
			return { label: "FINDING", summary: stringAt(args, "title") ?? stringAt(args, "targetUrl") ?? "" };
		case "finding_update":
			return {
				label: "UPDATE",
				summary: [stringAt(args, "findingId"), stringAt(args, "status")].filter(Boolean).join(" "),
			};
		case "finding_get":
			return { label: "FINDING", summary: stringAt(args, "findingId") ?? "" };
		case "finding_list":
			return { label: "FINDINGS", summary: stringAt(args, "status") ?? "" };
		case "finding_verify":
			return { label: "VERIFY", summary: stringAt(args, "findingId") ?? "" };
		case "recon_endpoints": {
			const flowIds = recordAt(args, "flowIds");
			const count = Array.isArray(flowIds) ? `${flowIds.length} flow` : "";
			const limit = numberAt(args, "limit");
			return {
				label: "RECON",
				summary: [count, limit === undefined ? "" : `limit ${limit}`].filter(Boolean).join(" "),
			};
		}
		case "fuzz_batch": {
			const placement = recordAt(args, "placement");
			return {
				label: "FUZZ",
				summary: [stringAt(args, "payloadSet"), stringAt(args, "flowId"), stringAt(placement, "kind")]
					.filter(Boolean)
					.join(" "),
			};
		}
		case "sandbox_exec":
			return { label: "SANDBOX", summary: firstLine(stringAt(args, "command")) };
		case "bash":
			return { label: "BASH", summary: firstLine(stringAt(args, "command")) };
		case "read":
		case "write":
		case "edit":
			return { label: toolName.toUpperCase(), summary: stringAt(args, "path") ?? "" };
		default:
			return {
				label: toolName
					.replace(/^browser_/, "")
					.slice(0, 10)
					.toUpperCase(),
				summary: stringAt(args, "url") ? compactUrl(stringAt(args, "url")) : "",
			};
	}
}

function formatDuration(durationMs: number): string {
	return durationMs >= 1000 ? `${(durationMs / 1000).toFixed(1)}s` : `${Math.round(durationMs)}ms`;
}

function formatScopeRule(theme: Theme, rule: HienaScopeRule, index: number, width: number): Segment[][] {
	const isAllow = rule.effect === "allow";
	const effectStyle: Style = isAllow
		? (text) => theme.bold(theme.fg("success", text))
		: (text) => theme.bold(theme.fg("error", text));
	const rows: Segment[][] = [];
	const methods = rule.methods === undefined || rule.methods.length === 0 ? "ANY" : rule.methods.join(",");
	rows.push([
		{ text: `${String(index + 1).padStart(2, "0")} `, style: (text) => theme.fg("dim", text) },
		{ text: isAllow ? "ALLOW" : "DENY", style: effectStyle },
		{ text: "  " },
		{ text: methods, style: (text) => theme.fg("accent", text) },
	]);
	pushWrapped(
		rows,
		rule.hosts === undefined || rule.hosts.length === 0 ? "*" : rule.hosts.join(", "),
		width,
		"   ",
		(text) => theme.fg("text", text),
	);
	const details: string[] = [];
	if (rule.schemes !== undefined && rule.schemes.length > 0) details.push(`scheme ${rule.schemes.join(",")}`);
	if (rule.ports !== undefined && rule.ports.length > 0) details.push(`port ${rule.ports.join(",")}`);
	if (rule.paths !== undefined && rule.paths.length > 0) details.push(`path ${rule.paths.join(",")}`);
	if (details.length > 0) {
		pushWrapped(rows, details.join(" · "), width, "   ", (text) => theme.fg("muted", text));
	}
	return rows;
}

function shortenHome(path: string): string {
	const home = homedir();
	if (home !== "" && (path === home || path.startsWith(`${home}/`))) {
		return path === home ? "~" : `~${path.slice(home.length)}`;
	}
	return path;
}

function actionSegments(theme: Theme, action: HienaToolAction): Segment[] {
	const status =
		action.status === "error"
			? { symbol: "✕", style: (text: string) => theme.fg("error", text) }
			: action.status === "ok"
				? { symbol: "✓", style: (text: string) => theme.fg("success", text) }
				: { symbol: "●", style: (text: string) => theme.fg("accent", text) };
	const segments: Segment[] = [
		{ text: status.symbol, style: status.style },
		{ text: " " },
		{ text: action.label, style: (text) => theme.bold(theme.fg("accent", text)) },
	];
	if (action.summary !== "") segments.push({ text: ` ${action.summary}`, style: (text) => theme.fg("muted", text) });
	if (action.durationMs !== undefined) {
		segments.push({ text: ` ${formatDuration(action.durationMs)}`, style: (text) => theme.fg("dim", text) });
	}
	return segments;
}

/** Full-height right panel summarizing the engagement scope and recent tool activity. */
export class HienaSidePanel {
	private readonly theme: Theme;
	private readonly state: HienaUiState;
	private readonly getRows: () => number;

	constructor(theme: Theme, state: HienaUiState, getRows: () => number) {
		this.theme = theme;
		this.state = state;
		this.getRows = getRows;
	}

	invalidate(): void {
		// Rendered on demand from live theme and state.
	}

	dispose(): void {
		// No resources.
	}

	render(width: number): string[] {
		const outerWidth = Math.max(12, Math.floor(width));
		const innerWidth = Math.max(1, outerWidth - 4);
		const totalRows = Math.max(8, Math.floor(this.getRows() || 36));
		const contentBudget = totalRows - 2;
		const theme = this.theme;
		const state = this.state;

		const content: string[] = [];
		const push = (segments: Segment[]) => {
			if (content.length < contentBudget) content.push(fitSegments(segments, innerWidth));
		};
		const sectionLabel = (label: string, suffix?: string) => {
			const segments: Segment[] = [{ text: label, style: (text) => theme.bold(theme.fg("accent", text)) }];
			if (suffix !== undefined) segments.push({ text: `  ${suffix}`, style: (text) => theme.fg("dim", text) });
			push(segments);
		};
		const kv = (key: string, value: string, style?: Style) => {
			push([
				{ text: key.padEnd(11), style: (text) => theme.fg("dim", text) },
				{ text: value, style: style ?? ((text) => theme.fg("text", text)) },
			]);
		};

		push([
			{ text: "PI HIENA", style: (text) => theme.bold(theme.fg("accent", text)) },
			{ text: " · ", style: (text) => theme.fg("dim", text) },
			state.busy
				? { text: "● LIVE", style: (text) => theme.fg("accent", text) }
				: { text: "○ IDLE", style: (text) => theme.fg("muted", text) },
		]);
		push([{ text: "─".repeat(innerWidth), style: (text) => theme.fg("borderMuted", text) }]);

		sectionLabel("SESSION");
		const scope = state.scope;
		let allow = 0;
		let deny = 0;
		if (scope !== undefined) {
			for (const rule of scope.policy.rules) {
				if (rule.effect === "allow") allow += 1;
				else deny += 1;
			}
		}
		kv("engagement", scope?.engagement?.name ?? "—");
		kv(
			"scope",
			scope === undefined ? "belum terhubung" : `r${scope.revision} · ${allow} allow · ${deny} deny`,
			scope === undefined ? (text) => theme.fg("dim", text) : undefined,
		);
		push([
			{ text: "mode".padEnd(11), style: (text) => theme.fg("dim", text) },
			{
				text: `strict ${state.strict === true ? "on" : "off"}`,
				style: (text) => (state.strict === true ? theme.fg("success", text) : theme.fg("muted", text)),
			},
			{ text: " · ", style: (text) => theme.fg("dim", text) },
			{
				text: scope?.policy.network.allowPrivateAddresses === true ? "private allowed" : "private blocked",
				style: (text) =>
					scope?.policy.network.allowPrivateAddresses === true
						? theme.fg("warning", text)
						: theme.fg("muted", text),
			},
		]);
		kv(
			"model",
			state.modelProvider !== undefined && state.modelId !== undefined
				? `${state.modelProvider}/${state.modelId}`
				: "—",
		);
		if (state.thinkingLevel !== undefined) kv("thinking", state.thinkingLevel, (text) => theme.fg("muted", text));
		if (state.cwd !== undefined) kv("workdir", shortenHome(state.cwd));
		if (scope?.policy.limits !== undefined) {
			const limits = scope.policy.limits;
			kv(
				"limits",
				`${limits.requestsPerSecond} rps · ${limits.perHostPerSecond}/host · ${limits.maxConcurrent} conc`,
				(text) => theme.fg("muted", text),
			);
		}
		push([]);

		const scopeRows: Segment[][] = [];
		if (scope === undefined) {
			pushWrapped(scopeRows, "menghubungkan ke Hiena service...", innerWidth, "", (text) => theme.fg("dim", text));
		} else if (scope.policy.rules.length === 0) {
			pushWrapped(scopeRows, "Scope kosong (default-deny).", innerWidth, "", (text) => theme.fg("warning", text));
			pushWrapped(scopeRows, "Tempel brief atau /hiena-scope <target>.", innerWidth, "", (text) =>
				theme.fg("muted", text),
			);
		} else {
			scope.policy.rules.forEach((rule, index) => {
				scopeRows.push(...formatScopeRule(theme, rule, index, innerWidth));
			});
		}

		sectionLabel(
			"SCOPE TARGETS",
			scope === undefined ? undefined : `${allow + deny} ${allow + deny === 1 ? "rule" : "rules"}`,
		);
		const reserveForActivity = 4;
		const scopeBudget = Math.max(1, contentBudget - content.length - 1 - reserveForActivity);
		const visibleScopeRows = scopeRows.slice(0, scopeBudget);
		if (scopeRows.length > visibleScopeRows.length) {
			const hidden = scopeRows.length - visibleScopeRows.length;
			visibleScopeRows.push([{ text: `… +${hidden} baris scope lain`, style: (text) => theme.fg("dim", text) }]);
		}
		for (const row of visibleScopeRows) push(row);

		if (content.length < contentBudget) {
			push([]);
			const actions = state.actions;
			sectionLabel(
				"ACTIVITY",
				actions.length > 0 ? `${actions.length} ${actions.length === 1 ? "call" : "calls"}` : undefined,
			);
			if (actions.length === 0) {
				push([{ text: "belum ada tool call", style: (text) => theme.fg("dim", text) }]);
			} else {
				const newestFirst = [...actions].reverse();
				const remaining = Math.max(0, contentBudget - content.length);
				const hidden = Math.max(0, newestFirst.length - remaining);
				const visible = newestFirst.slice(0, Math.max(0, remaining - (hidden > 0 ? 1 : 0)));
				for (const action of visible) push(actionSegments(theme, action));
				if (hidden > 0) {
					push([{ text: `… +${hidden} aktivitas lebih lama`, style: (text) => theme.fg("dim", text) }]);
				}
			}
		}

		const capped = content.slice(0, contentBudget);
		while (capped.length < contentBudget) capped.push(fitSegments([], innerWidth));
		const border: Style = (text) => theme.fg("borderMuted", text);
		const top = border(`┌${"─".repeat(Math.max(0, outerWidth - 2))}┐`);
		const bottom = border(`└${"─".repeat(Math.max(0, outerWidth - 2))}┘`);
		const body = capped.map((line) => `${border("│")} ${line} ${border("│")}`);
		return [top, ...body, bottom];
	}
}
