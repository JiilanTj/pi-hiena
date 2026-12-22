// Tool handlers: validation, scope/rate admission, flow recording, and model-facing results.

import type { WaitForSpec } from "../browser/controller.ts";
import { diffFlows, diffInputFromFlow, type FlowDiff } from "../diff.ts";
import { HienaError, toHienaError } from "../errors.ts";
import { type HopCheck, sendGuardedRequest } from "../http/client.ts";
import { grabKnowledge, parseKnowledgeGrabInput } from "../knowledge/grab.ts";
import { clampLimit, LIMITS } from "../limits.ts";
import { engagementPaths, ensureDirectory0700 } from "../paths.ts";
import { validatePayloadSetName } from "../payloads/payload-sets.ts";
import {
	type PresentedEvidence,
	type PresentedFlowResult,
	presentEvidence,
	presentFinding,
	presentFlowDetails,
	presentFlowResult,
} from "../presenter.ts";
import { extractEndpoints, type ReconFlowInput } from "../recon/extract.ts";
import { checkScopePolicyOnly } from "../scope/check.ts";
import { normalizeHttpUrl, normalizeMethod } from "../scope/policy.ts";
import { recordExchange } from "../store/flow-recorder.ts";
import { isSensitiveHeader } from "../store/redaction.ts";
import type {
	EvidenceRef,
	FindingSeverity,
	FindingStatus,
	FlowRecord,
	FlowSearchFilter,
	FlowSource,
	HeaderPair,
	JsonValue,
	ValidationCheck,
} from "../store/types.ts";
import {
	expectArgs,
	expectRecord,
	headerPairs,
	optionalNumber,
	optionalRecord,
	optionalString,
	optionalStringArray,
	requireEnum,
	requireString,
	requireStringArray,
} from "./args.ts";
import type { ToolContent, ToolResult } from "./protocol.ts";
import type { ActionAdmission, HienaService, ToolCallContext } from "./service.ts";

const SEVERITIES: readonly FindingSeverity[] = ["info", "low", "medium", "high", "critical"];
const FINDING_STATUSES: readonly FindingStatus[] = ["hypothesis", "reproduced", "verified", "rejected"];
const SOURCES: readonly FlowSource[] = ["browser", "proxy", "http", "replay"];
const BROWSER_MANAGED_HEADERS = new Set([
	"cookie",
	"host",
	"content-length",
	"connection",
	"origin",
	"referer",
	"transfer-encoding",
	"accept-encoding",
	"upgrade-insecure-requests",
]);

function jsonResult(details: unknown): ToolResult {
	return {
		content: [{ type: "text", text: JSON.stringify(details, null, 2) }],
		details: details as JsonValue,
	};
}

/** Dispatches one Hiena tool call to its handler. */
export async function dispatchToolHandler(
	service: HienaService,
	tool: string,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	switch (tool) {
		case "scope_status":
			return handleScopeStatus(service, rawArgs);
		case "knowledge_grabber":
			return await handleKnowledgeGrabber(service, rawArgs, context);
		case "browser_open":
			return handleBrowserOpen(service, rawArgs, context);
		case "browser_tabs":
			return handleBrowserTabs(service, rawArgs);
		case "browser_navigate":
			return handleBrowserNavigate(service, rawArgs, context);
		case "browser_snapshot":
			return handleBrowserSnapshot(service, rawArgs);
		case "browser_click":
			return handleBrowserClick(service, rawArgs, context);
		case "browser_hover":
			return handleBrowserHover(service, rawArgs, context);
		case "browser_type":
			return handleBrowserType(service, rawArgs);
		case "browser_select":
			return handleBrowserSelect(service, rawArgs);
		case "browser_press":
			return handleBrowserPress(service, rawArgs, context);
		case "browser_scroll":
			return handleBrowserScroll(service, rawArgs);
		case "browser_wait":
			return handleBrowserWait(service, rawArgs, context);
		case "browser_screenshot":
			return handleBrowserScreenshot(service, rawArgs);
		case "browser_console":
			return await handleBrowserConsole(service, rawArgs);
		case "browser_history":
			return await handleBrowserHistory(service, rawArgs, context);
		case "browser_close":
			return await handleBrowserClose(service, rawArgs);
		case "http_send":
			return handleHttpSend(service, rawArgs, context);
		case "recon_endpoints":
			return await handleReconEndpoints(service, rawArgs);
		case "fuzz_batch":
			return await handleFuzzBatch(service, rawArgs, context);
		case "sandbox_exec":
			return await handleSandboxExec(service, rawArgs, context);
		case "flow_search":
			return handleFlowSearch(service, rawArgs);
		case "flow_get":
			return handleFlowGet(service, rawArgs);
		case "flow_replay":
			return handleFlowReplay(service, rawArgs, context);
		case "flow_diff":
			return handleFlowDiff(service, rawArgs);
		case "flow_messages":
			return handleFlowMessages(service, rawArgs);
		case "proxy_status":
			return handleProxyStatus(service, rawArgs);
		case "evidence_save":
			return handleEvidenceSave(service, rawArgs);
		case "evidence_list":
			return handleEvidenceList(service, rawArgs);
		case "finding_create":
			return handleFindingCreate(service, rawArgs);
		case "finding_update":
			return handleFindingUpdate(service, rawArgs);
		case "finding_get":
			return handleFindingGet(service, rawArgs);
		case "finding_list":
			return handleFindingList(service, rawArgs);
		case "finding_verify":
			return handleFindingVerify(service, rawArgs, context);
		default:
			throw new HienaError("not_supported", `Tool not supported in phase 1: ${tool}`);
	}
}

// ---------------------------------------------------------------------------
// Scope
// ---------------------------------------------------------------------------

function handleScopeStatus(service: HienaService, rawArgs: unknown): ToolResult {
	expectArgs(rawArgs, [], "scope_status");
	const engagement = service.engagement();
	const { revision, policy } = engagement.currentScope();
	return jsonResult({
		engagement: { id: engagement.id, name: engagement.name },
		scopeRevision: revision,
		policy: {
			rules: policy.rules,
			limits: policy.limits,
			network: policy.network,
			browser: policy.browser,
			redaction: policy.redaction,
		},
	});
}

async function handleKnowledgeGrabber(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const input = parseKnowledgeGrabInput(rawArgs);
	const result = await grabKnowledge(input, {
		fetcher: (request) => service.fetchKnowledge(request),
		...(context.signal === undefined ? {} : { signal: context.signal }),
	});
	service.audit("agent", "knowledge_lookup", {
		decision: "ok",
		scopeRevision: service.engagement().currentScope().revision,
		detail: {
			source: result.source,
			mode: result.mode,
			results: result.results.length,
			...(input.query === undefined ? {} : { query: input.query.slice(0, 120) }),
			...(input.id === undefined ? {} : { id: input.id.slice(0, 80) }),
		},
	});
	return jsonResult(result);
}

// ---------------------------------------------------------------------------
// Browser
// ---------------------------------------------------------------------------

async function admitBrowserAction(service: HienaService, rawUrl: string, method: string): Promise<() => void> {
	const admission = await service.admitAction(rawUrl, method);
	if (admission.kind === "dns_failure") {
		throw new HienaError("internal", admission.message, { cause: "dns_failure", url: admission.url.url });
	}
	return admission.release;
}

async function handleBrowserOpen(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["url"], "browser_open");
	const url = optionalString(args, "url");
	const browser = await service.getBrowser();
	if (url === undefined) {
		const info = await browser.openTab();
		service.audit("agent", "browser_tab_opened", { detail: { tab: info.tab, url: info.url } });
		return jsonResult(info);
	}
	const release = await admitBrowserAction(service, url, "GET");
	let tab: string | null = null;
	try {
		const opened = await browser.openTab();
		tab = opened.tab;
		const info = await browser.navigate(tab, url, "load", LIMITS.waitTimeoutDefaultMs, context.signal);
		await browser.flushCaptures();
		service.audit("agent", "browser_tab_opened", { detail: { tab: info.tab, url: info.url } });
		return jsonResult(info);
	} catch (error) {
		if (tab !== null) await browser.closeTab(tab).catch(() => undefined);
		throw error;
	} finally {
		release();
	}
}

async function handleBrowserTabs(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	expectArgs(rawArgs, [], "browser_tabs");
	const browser = service.peekBrowser();
	if (browser === null) return jsonResult({ tabs: [] });
	return jsonResult({ tabs: await browser.listTabs() });
}

async function handleBrowserNavigate(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "url", "wait"], "browser_navigate");
	const tab = optionalString(args, "tab");
	const url = requireString(args, "url");
	const wait =
		args.wait === undefined ? "load" : requireEnum(args.wait, ["load", "domcontentloaded", "none"] as const, "wait");
	const browser = await service.getBrowser();
	const release = await admitBrowserAction(service, url, "GET");
	let createdTab: string | null = null;
	try {
		let targetTab = tab;
		if (targetTab === undefined && browser.tabCount() === 0) {
			const opened = await browser.openTab();
			targetTab = opened.tab;
			createdTab = opened.tab;
			service.audit("agent", "browser_tab_opened", { detail: { tab: opened.tab, url: opened.url } });
		}
		const info = await browser.navigate(targetTab, url, wait, LIMITS.waitTimeoutDefaultMs, context.signal);
		await browser.flushCaptures();
		return jsonResult(info);
	} catch (error) {
		if (createdTab !== null) await browser.closeTab(createdTab).catch(() => undefined);
		throw error;
	} finally {
		release();
	}
}

async function handleBrowserSnapshot(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "view", "maxChars"], "browser_snapshot");
	const tab = optionalString(args, "tab");
	const view =
		args.view === undefined ? "actionable" : requireEnum(args.view, ["actionable", "text"] as const, "view");
	const maxChars = clampLimit(
		optionalNumber(args, "maxChars"),
		LIMITS.snapshotCharsDefault,
		1,
		LIMITS.snapshotCharsMax,
	);
	const browser = await service.getBrowser();
	return jsonResult(await browser.snapshot(tab, view, maxChars));
}

async function handleBrowserClick(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "ref", "button", "clickCount"], "browser_click");
	const tab = optionalString(args, "tab");
	const ref = requireString(args, "ref");
	const button =
		args.button === undefined ? "left" : requireEnum(args.button, ["left", "right", "middle"] as const, "button");
	const clickCount = optionalNumber(args, "clickCount") ?? 1;
	if (!Number.isInteger(clickCount) || clickCount < 1 || clickCount > 2) {
		throw new HienaError("invalid_arguments", "clickCount must be 1 or 2");
	}
	const browser = await service.getBrowser();
	const result = await browser.click(tab, ref, {
		button,
		clickCount,
		...(context.signal === undefined ? {} : { signal: context.signal }),
	});
	await browser.flushCaptures();
	return jsonResult(result);
}

async function handleBrowserHover(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "ref"], "browser_hover");
	const tab = optionalString(args, "tab");
	const ref = requireString(args, "ref");
	const browser = await service.getBrowser();
	return jsonResult(await browser.hover(tab, ref, context.signal));
}

async function handleBrowserType(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "ref", "text", "mode"], "browser_type");
	const tab = optionalString(args, "tab");
	const ref = requireString(args, "ref");
	const text = requireString(args, "text");
	const mode = args.mode === undefined ? "replace" : requireEnum(args.mode, ["replace", "append"] as const, "mode");
	const browser = await service.getBrowser();
	return jsonResult(await browser.type(tab, ref, text, mode));
}

async function handleBrowserSelect(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "ref", "value", "label"], "browser_select");
	const tab = optionalString(args, "tab");
	const ref = requireString(args, "ref");
	const value = optionalString(args, "value");
	const label = optionalString(args, "label");
	if ((value === undefined && label === undefined) || (value !== undefined && label !== undefined)) {
		throw new HienaError("invalid_arguments", "browser_select requires exactly one of value or label");
	}
	const browser = await service.getBrowser();
	return jsonResult(await browser.select(tab, ref, value === undefined ? { label: label as string } : { value }));
}

async function handleBrowserPress(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "key"], "browser_press");
	const tab = optionalString(args, "tab");
	const key = requireString(args, "key");
	const browser = await service.getBrowser();
	const result = await browser.press(tab, key, context.signal);
	await browser.flushCaptures();
	return jsonResult(result);
}

async function handleBrowserScroll(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "direction", "amount"], "browser_scroll");
	const tab = optionalString(args, "tab");
	const direction = requireEnum(args.direction, ["down", "up", "top", "bottom"] as const, "direction");
	const amount = optionalNumber(args, "amount");
	if (amount !== undefined && amount < 0) throw new HienaError("invalid_arguments", "amount must be >= 0");
	const browser = await service.getBrowser();
	return jsonResult(await browser.scroll(tab, direction, amount));
}

async function handleBrowserWait(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "for", "timeoutMs"], "browser_wait");
	const tab = optionalString(args, "tab");
	const forSpec = expectRecord(args.for, "for");
	const kind = requireEnum(forSpec.kind, ["load", "selector", "network_idle", "user"] as const, "for.kind");
	let parsedFor: WaitForSpec["for"];
	if (kind === "load") {
		expectRecord(forSpec, "for", ["kind"]);
		parsedFor = { kind: "load" };
	} else if (kind === "user") {
		expectRecord(forSpec, "for", ["kind"]);
		parsedFor = { kind: "user" };
	} else if (kind === "network_idle") {
		expectRecord(forSpec, "for", ["kind", "idleMs"]);
		const idleMs = optionalNumber(forSpec, "idleMs");
		if (idleMs !== undefined && idleMs < 0) throw new HienaError("invalid_arguments", "idleMs must be >= 0");
		parsedFor = { kind: "network_idle", ...(idleMs === undefined ? {} : { idleMs }) };
	} else {
		expectRecord(forSpec, "for", ["kind", "selector", "state"]);
		const selector = requireString(forSpec, "selector", "for.selector");
		const state =
			forSpec.state === undefined
				? undefined
				: requireEnum(forSpec.state, ["present", "visible", "removed"] as const, "for.state");
		parsedFor = { kind: "selector", selector, ...(state === undefined ? {} : { state }) };
	}
	const maxTimeout = kind === "user" ? LIMITS.userWaitTimeoutMaxMs : LIMITS.waitTimeoutMaxMs;
	const timeoutMs = clampLimit(optionalNumber(args, "timeoutMs"), LIMITS.waitTimeoutDefaultMs, 1, maxTimeout);
	const browser = await service.getBrowser();
	const result = await browser.wait(tab, { for: parsedFor }, timeoutMs, context.signal);
	await browser.flushCaptures();
	return jsonResult(result);
}

async function handleBrowserScreenshot(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "scope"], "browser_screenshot");
	const tab = optionalString(args, "tab");
	const scope =
		args.scope === undefined ? "viewport" : requireEnum(args.scope, ["viewport", "page"] as const, "scope");
	const browser = await service.getBrowser();
	const shot = await browser.screenshot(tab, scope);
	const engagement = service.engagement();
	const stored = await engagement.artifacts.store(shot.png, "image/png");
	engagement.store.recordArtifact(stored.hash, stored.size, "image/png");
	const details = { artifactHash: stored.hash, width: shot.width, height: shot.height };
	const content: ToolContent[] = [
		{ type: "image", data: shot.png.toString("base64"), mimeType: "image/png" },
		{ type: "text", text: JSON.stringify(details) },
	];
	return { content, details: details as JsonValue };
}

async function handleBrowserConsole(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "afterSeq", "limit"], "browser_console");
	const tab = optionalString(args, "tab");
	const afterSeqRaw = optionalNumber(args, "afterSeq");
	if (afterSeqRaw !== undefined && (!Number.isInteger(afterSeqRaw) || afterSeqRaw < 0)) {
		throw new HienaError("invalid_arguments", "afterSeq must be a non-negative integer");
	}
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.consoleEntries, 1, LIMITS.consoleEntriesMax);
	const browser = await service.getBrowser();
	return jsonResult(await browser.console(tab, afterSeqRaw ?? 0, limit));
}

async function handleBrowserHistory(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab", "action", "wait"], "browser_history");
	const tab = optionalString(args, "tab");
	const action = requireEnum(args.action, ["back", "forward", "reload"] as const, "action");
	const wait =
		args.wait === undefined ? "load" : requireEnum(args.wait, ["load", "domcontentloaded", "none"] as const, "wait");
	const browser = await service.getBrowser();
	if (action === "reload") {
		const info = await browser.currentInfo(tab);
		if (info.url.startsWith("http://") || info.url.startsWith("https://")) {
			const release = await admitBrowserAction(service, info.url, "GET");
			try {
				const result = await browser.history(tab, action, wait, LIMITS.waitTimeoutDefaultMs, context.signal);
				await browser.flushCaptures();
				return jsonResult(result);
			} finally {
				release();
			}
		}
	}
	const result = await browser.history(tab, action, wait, LIMITS.waitTimeoutDefaultMs, context.signal);
	await browser.flushCaptures();
	return jsonResult(result);
}

async function handleBrowserClose(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["tab"], "browser_close");
	const tab = optionalString(args, "tab");
	const browser = await service.getBrowser();
	const result = await browser.closeTab(tab);
	service.audit("agent", "browser_tab_closed", { detail: { tab: result.closed ? (tab ?? "active") : tab } });
	return jsonResult(result);
}

// ---------------------------------------------------------------------------
// HTTP / traffic
// ---------------------------------------------------------------------------

interface GuardedRequestParams {
	method: string;
	url: string;
	headers: HeaderPair[];
	body: Buffer | null;
	redirects: "manual" | "follow";
	timeoutMs: number;
	source: FlowSource;
	parentFlowId?: string | null;
}

interface GuardedResult {
	final: FlowRecord;
	hops: FlowRecord[];
}

async function runGuardedRequest(
	service: HienaService,
	params: GuardedRequestParams,
	options: { admission?: ActionAdmission; signal?: AbortSignal } = {},
): Promise<GuardedResult> {
	const engagement = service.engagement();
	const admission = options.admission ?? (await service.admitAction(params.url, params.method));
	if (admission.kind === "dns_failure") {
		const flow = await recordExchange(
			engagement.store,
			engagement.artifacts,
			{
				source: params.source,
				parentFlowId: params.parentFlowId ?? null,
				startedAt: Date.now(),
				durationMs: 0,
				scopeRevision: admission.scopeRevision,
				request: {
					method: params.method,
					url: admission.url.url,
					httpVersion: null,
					headers: params.headers,
					body: params.body,
					...(params.body === null ? {} : { bodySize: params.body.length }),
				},
				response: null,
				error: { code: "dns_failure", message: admission.message },
			},
			LIMITS.captureBodyHttpMax,
		);
		service.audit("agent", "network_request", {
			decision: "error",
			errorCode: "dns_failure",
			scopeRevision: admission.scopeRevision,
			detail: { flowId: flow.id, method: flow.request.method, url: flow.request.url, source: params.source },
		});
		return { final: flow, hops: [flow] };
	}
	const release = admission.release;
	try {
		const verifyHop: HopCheck = async (url, method) => await service.checkHop(url, method);
		const outcome = await sendGuardedRequest({
			method: params.method,
			url: params.url,
			headers: params.headers,
			body: params.body,
			redirects: params.redirects,
			timeoutMs: params.timeoutMs,
			verifyHop,
			captureCap: LIMITS.captureBodyHttpMax,
			...(options.signal === undefined ? {} : { signal: options.signal }),
		});
		const hops: FlowRecord[] = [];
		let parentForNext = params.parentFlowId ?? null;
		for (const hop of outcome.hops) {
			const flow = await recordExchange(
				engagement.store,
				engagement.artifacts,
				{
					source: params.source,
					parentFlowId: params.source === "replay" ? parentForNext : (params.parentFlowId ?? null),
					startedAt: hop.startedAt,
					durationMs: hop.durationMs,
					scopeRevision: admission.scopeRevision,
					request: hop.request,
					response: hop.response ?? null,
					error: hop.error ?? null,
				},
				LIMITS.captureBodyHttpMax,
			);
			hops.push(flow);
			parentForNext = flow.id;
			service.audit("agent", "network_request", {
				decision: hop.error === undefined ? "ok" : "error",
				errorCode: hop.error?.code ?? null,
				scopeRevision: admission.scopeRevision,
				detail: {
					flowId: flow.id,
					method: flow.request.method,
					url: flow.request.url,
					status: flow.response?.status ?? null,
					source: params.source,
				},
			});
		}
		if (outcome.kind === "denied") {
			throw new HienaError("scope_denied", outcome.message, {
				reason: outcome.reason,
				url: outcome.url,
				...(outcome.ruleId === undefined ? {} : { ruleId: outcome.ruleId }),
			});
		}
		const final = hops.at(-1);
		if (final === undefined) throw new HienaError("internal", "HTTP request produced no hop");
		return { final, hops };
	} finally {
		release();
	}
}

async function presentResultForFlow(
	service: HienaService,
	flow: FlowRecord,
	bodyLimit?: number,
): Promise<PresentedFlowResult> {
	const engagement = service.engagement();
	const extraHeaders = engagement.currentScope().policy.redaction.extraHeaders;
	return await presentFlowResult(flow, engagement.artifacts, extraHeaders, bodyLimit);
}

function parseBodyArg(value: unknown, label: string): Buffer | null {
	if (value === undefined) return null;
	const record = expectRecord(value, label);
	const kind = requireEnum(record.kind, ["text", "base64"] as const, `${label}.kind`);
	if (kind === "text") {
		expectRecord(record, label, ["kind", "text"]);
		return Buffer.from(requireString(record, "text", `${label}.text`), "utf8");
	}
	expectRecord(record, label, ["kind", "data"]);
	return Buffer.from(requireString(record, "data", `${label}.data`), "base64");
}

type AuthSpec = { kind: "none" } | { kind: "browser"; tab: string } | { kind: "credential"; name: string };

function parseAuthArg(value: unknown): AuthSpec {
	if (value === undefined) return { kind: "none" };
	const record = expectRecord(value, "auth");
	const kind = requireEnum(record.kind, ["none", "browser", "credential"] as const, "auth.kind");
	if (kind === "none") {
		expectRecord(record, "auth", ["kind"]);
		return { kind: "none" };
	}
	if (kind === "browser") {
		expectRecord(record, "auth", ["kind", "tab"]);
		return { kind: "browser", tab: requireString(record, "tab", "auth.tab") };
	}
	expectRecord(record, "auth", ["kind", "name"]);
	return { kind: "credential", name: requireString(record, "name", "auth.name") };
}

async function sendInTabAndRecord(
	service: HienaService,
	request: { tab: string; method: string; url: string; headers: HeaderPair[]; body: Buffer | null; timeoutMs: number },
	source: FlowSource,
): Promise<FlowRecord> {
	const engagement = service.engagement();
	const admission = await service.admitAction(request.url, request.method);
	if (admission.kind === "dns_failure") {
		throw new HienaError("internal", admission.message, { cause: "dns_failure", url: admission.url.url });
	}
	try {
		const browser = await service.getBrowser();
		const headers = request.headers.filter(([name]) => !BROWSER_MANAGED_HEADERS.has(name.toLowerCase()));
		const normalized = normalizeHttpUrl(request.url);
		const { flowId } = await browser.sendInTab(request.tab, {
			method: request.method,
			url: normalized.url,
			headers,
			body: request.body,
			redirects: "manual",
			timeoutMs: request.timeoutMs,
		});
		await browser.flushCaptures();
		const flow = engagement.store.getFlow(flowId);
		if (flow === undefined) throw new HienaError("internal", "Captured browser flow disappeared");
		service.audit("agent", "network_request", {
			decision: flow.error === null ? "ok" : "error",
			errorCode: flow.error?.code ?? null,
			scopeRevision: admission.scopeRevision,
			detail: {
				flowId: flow.id,
				method: flow.request.method,
				url: flow.request.url,
				status: flow.response?.status ?? null,
				source,
			},
		});
		return flow;
	} finally {
		admission.release();
	}
}

async function handleHttpSend(service: HienaService, rawArgs: unknown, context: ToolCallContext): Promise<ToolResult> {
	const args = expectArgs(
		rawArgs,
		["method", "url", "headers", "body", "auth", "redirects", "timeoutMs"],
		"http_send",
	);
	const method = normalizeMethod(requireString(args, "method"));
	const url = requireString(args, "url");
	let headers = args.headers === undefined ? [] : headerPairs(args.headers, "headers");
	const body = parseBodyArg(args.body, "body");
	const auth = parseAuthArg(args.auth);
	const redirects =
		args.redirects === undefined ? "manual" : requireEnum(args.redirects, ["manual", "follow"] as const, "redirects");
	const timeoutMs = clampLimit(
		optionalNumber(args, "timeoutMs"),
		LIMITS.httpTimeoutDefaultMs,
		1,
		LIMITS.httpTimeoutMaxMs,
	);
	if (auth.kind === "credential") {
		const credentialHeaders = await service.useCredential(auth.name);
		headers = mergeCredentialHeaders(credentialHeaders, headers);
	}
	if (auth.kind === "browser") {
		if (redirects === "follow") {
			throw new HienaError("not_supported", "redirects: follow is not supported for browser-context requests");
		}
		const flow = await sendInTabAndRecord(service, { tab: auth.tab, method, url, headers, body, timeoutMs }, "http");
		return jsonResult(await presentResultForFlow(service, flow));
	}
	const { final } = await runGuardedRequest(
		service,
		{
			method,
			url,
			headers,
			body,
			redirects,
			timeoutMs,
			source: "http",
		},
		context.signal === undefined ? {} : { signal: context.signal },
	);
	return jsonResult(await presentResultForFlow(service, final));
}

async function handleReconEndpoints(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["flowIds", "limit"], "recon_endpoints");
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.reconCandidatesDefault, 1, LIMITS.reconCandidatesMax);
	const engagement = service.engagement();
	const flows: FlowRecord[] = [];
	if (args.flowIds !== undefined) {
		const flowIds = requireStringArray(args, "flowIds", "flowIds");
		if (flowIds.length > LIMITS.reconFlowIdsMax) {
			throw new HienaError("invalid_arguments", `flowIds exceeds ${LIMITS.reconFlowIdsMax} entries`);
		}
		const seen = new Set<string>();
		for (const flowId of flowIds) {
			if (seen.has(flowId)) continue;
			seen.add(flowId);
			const flow = engagement.store.getFlow(flowId);
			if (flow === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
			flows.push(flow);
		}
	} else {
		const recent = engagement.store.searchFlows({}, LIMITS.flowSearchRowsMax).items;
		for (const summary of recent) {
			if (flows.length >= LIMITS.reconRecentFlowsMax) break;
			const flow = engagement.store.getFlow(summary.id);
			if (flow === undefined || flow.response === null) continue;
			const body = flow.response.body;
			if (body === null || body.unavailable || body.hash === null) continue;
			flows.push(flow);
		}
	}
	const inputs: ReconFlowInput[] = [];
	for (const flow of flows) {
		if (flow.response === null) continue;
		const body = flow.response.body;
		if (body === null || body.unavailable || body.hash === null) continue;
		const prefix = await engagement.artifacts.readPrefix(body.hash, LIMITS.reconBodyBytesMax);
		if (prefix === null) continue;
		inputs.push({
			id: flow.id,
			requestUrl: flow.request.url,
			mime: flow.response.mime,
			bytes: prefix.bytes,
			truncated: prefix.truncated || body.truncated,
		});
	}
	const scope = engagement.currentScope();
	const result = extractEndpoints(inputs, {
		candidateLimit: limit,
		isInScope: (url) => checkScopePolicyOnly(scope.policy, url, "GET").kind === "allowed",
	});
	return jsonResult({ candidates: result.candidates, truncated: result.truncated });
}

function setHeaderValue(headers: HeaderPair[], name: string, value: string): HeaderPair[] {
	const lower = name.toLowerCase();
	const result = headers.filter(([existing]) => existing.toLowerCase() !== lower);
	result.push([name, value]);
	return result;
}

async function abortableSleep(ms: number, signal: AbortSignal | undefined): Promise<boolean> {
	if (signal?.aborted) return false;
	return await new Promise<boolean>((resolve) => {
		const onAbort = () => {
			clearTimeout(timer);
			resolve(false);
		};
		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", onAbort);
			resolve(true);
		}, ms);
		signal?.addEventListener("abort", onAbort, { once: true });
	});
}

async function admitWithBackoff(
	service: HienaService,
	url: string,
	method: string,
	signal: AbortSignal | undefined,
): Promise<ActionAdmission | null> {
	for (;;) {
		if (signal?.aborted) return null;
		try {
			return await service.admitAction(url, method);
		} catch (error) {
			const he = toHienaError(error);
			if (he.code !== "rate_limited") throw he;
			const retryAfter = typeof he.details?.retryAfterMs === "number" ? he.details.retryAfterMs : 25;
			const slept = await abortableSleep(Math.min(Math.max(retryAfter, 1), 5000), signal);
			if (!slept || signal?.aborted) return null;
		}
	}
}

type FuzzPlacement =
	| { kind: "url"; template: string }
	| { kind: "body"; template: string }
	| { kind: "query"; name: string }
	| { kind: "header"; name: string };

interface FuzzResultItem {
	index: number;
	payload: string;
	flowId?: string;
	status?: number | null;
	errorCode?: string;
}

interface PreparedFuzzRequest {
	index: number;
	payload: string;
	method: string;
	url: string;
	headers: HeaderPair[];
	body: Buffer | null;
}

function parseFuzzPlacement(value: unknown, method: string): FuzzPlacement {
	const record = expectRecord(value, "placement");
	const kind = requireEnum(record.kind, ["url", "body", "query", "header"] as const, "placement.kind");
	if (kind === "url" || kind === "body") {
		expectRecord(record, "placement", ["kind", "template"]);
		const template = requireString(record, "template", "placement.template");
		if (template.length > LIMITS.fuzzTemplateCharsMax) {
			throw new HienaError(
				"invalid_arguments",
				`placement.template exceeds ${LIMITS.fuzzTemplateCharsMax} characters`,
			);
		}
		if (!template.includes("{{payload}}")) {
			throw new HienaError("invalid_arguments", "placement.template must contain {{payload}}");
		}
		if (kind === "body" && (method === "GET" || method === "HEAD")) {
			throw new HienaError("invalid_arguments", "body placement requires a body-capable request method");
		}
		return { kind, template };
	}
	if (kind === "query") {
		expectRecord(record, "placement", ["kind", "name"]);
		const name = requireString(record, "name", "placement.name");
		if (name === "" || name.length > 128 || /[\s#&=?\r\n]/.test(name)) {
			throw new HienaError("invalid_arguments", "placement.name is not a valid query parameter name");
		}
		return { kind, name };
	}
	expectRecord(record, "placement", ["kind", "name"]);
	const name = requireString(record, "name", "placement.name");
	if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
		throw new HienaError("invalid_arguments", "placement.name is not a valid header name");
	}
	return { kind, name };
}

async function handleFuzzBatch(service: HienaService, rawArgs: unknown, context: ToolCallContext): Promise<ToolResult> {
	const args = expectArgs(
		rawArgs,
		["flowId", "payloadSet", "placement", "limit", "concurrency", "timeoutMs"],
		"fuzz_batch",
	);
	const flowId = requireString(args, "flowId");
	const payloadSetName = validatePayloadSetName(requireString(args, "payloadSet"));
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.fuzzRequestsDefault, 1, LIMITS.fuzzRequestsMax);
	const concurrency = clampLimit(
		optionalNumber(args, "concurrency"),
		LIMITS.fuzzConcurrencyDefault,
		1,
		LIMITS.fuzzConcurrencyMax,
	);
	const timeoutMs = clampLimit(
		optionalNumber(args, "timeoutMs"),
		LIMITS.httpTimeoutDefaultMs,
		1,
		LIMITS.httpTimeoutMaxMs,
	);
	const engagement = service.engagement();
	const parent = engagement.store.getFlow(flowId);
	if (parent === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
	const items = engagement.store.getPayloadSet(payloadSetName);
	if (items === undefined) {
		throw new HienaError("payload_not_found", `Payload set not found: ${payloadSetName}`);
	}
	const placement = parseFuzzPlacement(args.placement, parent.request.method);
	const selectedItems = items.slice(0, limit);
	const base = await buildReplayRequest(service, parent, undefined, "raw", { kind: "inherit" });
	const scope = engagement.currentScope();
	const prepared: PreparedFuzzRequest[] = [];
	for (let index = 0; index < selectedItems.length; index++) {
		const payload = selectedItems[index] as string;
		const method = base.method;
		let url = base.url;
		let headers = base.headers.map(([name, value]) => [name, value] as HeaderPair);
		let body = base.body;
		if (placement.kind === "url") {
			try {
				url = normalizeHttpUrl(placement.template.replaceAll("{{payload}}", payload)).url;
			} catch {
				throw new HienaError("invalid_arguments", `Payload index ${index} produced an invalid URL`);
			}
		} else if (placement.kind === "query") {
			const parsed = new URL(url);
			parsed.searchParams.set(placement.name, payload);
			url = normalizeHttpUrl(parsed.toString()).url;
		} else if (placement.kind === "header") {
			headers = setHeaderValue(headers, placement.name, payload);
		} else {
			body = Buffer.from(placement.template.replaceAll("{{payload}}", payload), "utf8");
		}
		const check = checkScopePolicyOnly(scope.policy, url, method);
		if (check.kind === "denied") {
			throw new HienaError("scope_denied", check.message, {
				reason: check.reason,
				url: check.url,
				payloadIndex: index,
				...(check.ruleId === undefined ? {} : { ruleId: check.ruleId }),
			});
		}
		prepared.push({ index, payload, method, url, headers, body });
	}
	const signal = context.signal;
	const results: Array<FuzzResultItem | undefined> = new Array(prepared.length);
	let next = 0;
	let cancelled = false;
	let fatal: unknown;
	const worker = async (): Promise<void> => {
		for (;;) {
			if (fatal !== undefined) return;
			if (signal?.aborted) {
				cancelled = true;
				return;
			}
			const index = next;
			next += 1;
			if (index >= prepared.length) return;
			const item = prepared[index] as PreparedFuzzRequest;
			let admission: ActionAdmission | null;
			try {
				admission = await admitWithBackoff(service, item.url, item.method, signal);
			} catch (error) {
				if (fatal === undefined) fatal = error;
				return;
			}
			if (admission === null) {
				cancelled = true;
				return;
			}
			try {
				const { final } = await runGuardedRequest(
					service,
					{
						method: item.method,
						url: item.url,
						headers: item.headers,
						body: item.body,
						redirects: "manual",
						timeoutMs,
						source: "replay",
						parentFlowId: parent.id,
					},
					{ admission, ...(signal === undefined ? {} : { signal }) },
				);
				results[index] = {
					index,
					payload: item.payload,
					flowId: final.id,
					status: final.response?.status ?? null,
					...(final.error === null ? {} : { errorCode: final.error.code }),
				};
			} catch (error) {
				if (fatal === undefined) fatal = error;
				return;
			}
			if (signal?.aborted) {
				cancelled = true;
				return;
			}
		}
	};
	const workerCount = Math.max(1, Math.min(concurrency, prepared.length));
	const workers: Array<Promise<void>> = [];
	for (let index = 0; index < workerCount; index++) workers.push(worker());
	await Promise.allSettled(workers);
	if (fatal !== undefined) throw fatal;
	const collected = results
		.filter((item): item is FuzzResultItem => item !== undefined)
		.sort((a, b) => a.index - b.index);
	const details = {
		payloadSet: payloadSetName,
		flowId: parent.id,
		selected: prepared.length,
		attempted: collected.length,
		cancelled,
		results: collected,
	};
	service.audit("agent", "fuzz_batch", {
		decision: cancelled ? "cancelled" : "ok",
		scopeRevision: engagement.currentScope().revision,
		detail: {
			flowId: parent.id,
			payloadSet: payloadSetName,
			selected: prepared.length,
			attempted: collected.length,
			cancelled,
		},
	});
	return jsonResult(details);
}

async function handleSandboxExec(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["command", "timeoutMs"], "sandbox_exec");
	const command = requireString(args, "command");
	if (command.trim() === "") throw new HienaError("invalid_arguments", "command must not be empty");
	if (command.length > LIMITS.sandboxCommandCharsMax) {
		throw new HienaError("invalid_arguments", `command exceeds ${LIMITS.sandboxCommandCharsMax} characters`);
	}
	const timeoutMs = clampLimit(
		optionalNumber(args, "timeoutMs"),
		LIMITS.sandboxTimeoutDefaultMs,
		1,
		LIMITS.sandboxTimeoutMaxMs,
	);
	const engagement = service.engagement();
	const workspaceDir = engagementPaths(service.paths, engagement.id).sandboxDir;
	ensureDirectory0700(workspaceDir);
	const result = await service.runSandbox({
		command,
		workspaceDir,
		timeoutMs,
		...(context.signal === undefined ? {} : { signal: context.signal }),
	});
	service.audit("agent", "sandbox_exec", {
		decision: result.cancelled ? "cancelled" : result.timedOut || result.exitCode !== 0 ? "error" : "ok",
		scopeRevision: engagement.currentScope().revision,
		detail: {
			exitCode: result.exitCode,
			timedOut: result.timedOut,
			cancelled: result.cancelled,
			durationMs: result.durationMs,
			image: result.image,
			stdoutBytes: Buffer.byteLength(result.stdout, "utf8"),
			stderrBytes: Buffer.byteLength(result.stderr, "utf8"),
		},
	});
	return jsonResult(result);
}

function parseFlowFilter(value: unknown): FlowSearchFilter {
	if (value === undefined) return {};
	const record = expectRecord(value, "filter", [
		"source",
		"hosts",
		"methods",
		"statuses",
		"mimePrefix",
		"tab",
		"parentFlowId",
		"sinceMs",
		"untilMs",
		"urlText",
	]);
	const filter: FlowSearchFilter = {};
	if (record.source !== undefined) filter.source = requireEnum(record.source, SOURCES, "filter.source");
	if (record.hosts !== undefined) {
		const hosts = requireStringArray(record, "hosts", "filter.hosts");
		filter.hosts = hosts.map((host) => host.toLowerCase());
	}
	if (record.methods !== undefined) {
		const methods = requireStringArray(record, "methods", "filter.methods");
		filter.methods = methods.map((method) => normalizeMethod(method));
	}
	if (record.statuses !== undefined) {
		if (!Array.isArray(record.statuses))
			throw new HienaError("invalid_arguments", "filter.statuses must be an array");
		const statuses: Array<number | [number, number]> = [];
		for (const entry of record.statuses) {
			if (typeof entry === "number" && Number.isInteger(entry)) {
				statuses.push(entry);
			} else if (
				Array.isArray(entry) &&
				entry.length === 2 &&
				typeof entry[0] === "number" &&
				typeof entry[1] === "number" &&
				Number.isInteger(entry[0]) &&
				Number.isInteger(entry[1]) &&
				entry[0] <= entry[1]
			) {
				statuses.push([entry[0], entry[1]]);
			} else {
				throw new HienaError("invalid_arguments", "filter.statuses entries must be integers or [min, max] pairs");
			}
		}
		filter.statuses = statuses;
	}
	if (record.mimePrefix !== undefined) filter.mimePrefix = requireString(record, "mimePrefix", "filter.mimePrefix");
	if (record.tab !== undefined) filter.tab = requireString(record, "tab", "filter.tab");
	if (record.parentFlowId !== undefined)
		filter.parentFlowId = requireString(record, "parentFlowId", "filter.parentFlowId");
	if (record.sinceMs !== undefined) filter.sinceMs = optionalNumber(record, "sinceMs", "filter.sinceMs");
	if (record.untilMs !== undefined) filter.untilMs = optionalNumber(record, "untilMs", "filter.untilMs");
	if (record.urlText !== undefined) filter.urlText = requireString(record, "urlText", "filter.urlText");
	return filter;
}

function handleFlowSearch(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["filter", "limit", "cursor"], "flow_search");
	const filter = parseFlowFilter(args.filter);
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
	const cursor = optionalString(args, "cursor");
	const engagement = service.engagement();
	return jsonResult(engagement.store.searchFlows(filter, limit, cursor));
}

async function handleFlowGet(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["flowId", "bodyLimit"], "flow_get");
	const flowId = requireString(args, "flowId");
	const bodyLimit = optionalNumber(args, "bodyLimit");
	const engagement = service.engagement();
	const flow = engagement.store.getFlow(flowId);
	if (flow === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
	const extraHeaders = engagement.currentScope().policy.redaction.extraHeaders;
	const details = await presentFlowDetails(flow, engagement.artifacts, extraHeaders, bodyLimit);
	const wsMessageCount = engagement.store.countFlowMessages(flowId);
	if (wsMessageCount > 0) details.wsMessageCount = wsMessageCount;
	return jsonResult(details);
}

interface ReplayOverrides {
	method?: string;
	url?: string;
	headers?: { set?: HeaderPair[]; remove?: string[] };
	body?: { kind: "text"; text: string } | { kind: "base64"; data: string } | { kind: "none" };
}

function parseReplayOverrides(value: unknown): ReplayOverrides | undefined {
	if (value === undefined) return undefined;
	const record = expectRecord(value, "overrides", ["method", "url", "headers", "body"]);
	const overrides: ReplayOverrides = {};
	if (record.method !== undefined)
		overrides.method = normalizeMethod(requireString(record, "method", "overrides.method"));
	if (record.url !== undefined) overrides.url = requireString(record, "url", "overrides.url");
	if (record.headers !== undefined) {
		const headersRecord = expectRecord(record.headers, "overrides.headers", ["set", "remove"]);
		const parsed: { set?: HeaderPair[]; remove?: string[] } = {};
		if (headersRecord.set !== undefined) parsed.set = headerPairs(headersRecord.set, "overrides.headers.set");
		if (headersRecord.remove !== undefined) {
			parsed.remove = requireStringArray(headersRecord, "remove", "overrides.headers.remove").map((name) =>
				name.toLowerCase(),
			);
		}
		overrides.headers = parsed;
	}
	if (record.body !== undefined) {
		const bodyRecord = expectRecord(record.body, "overrides.body");
		const kind = requireEnum(bodyRecord.kind, ["text", "base64", "none"] as const, "overrides.body.kind");
		if (kind === "text") {
			expectRecord(bodyRecord, "overrides.body", ["kind", "text"]);
			overrides.body = { kind: "text", text: requireString(bodyRecord, "text", "overrides.body.text") };
		} else if (kind === "base64") {
			expectRecord(bodyRecord, "overrides.body", ["kind", "data"]);
			overrides.body = { kind: "base64", data: requireString(bodyRecord, "data", "overrides.body.data") };
		} else {
			expectRecord(bodyRecord, "overrides.body", ["kind"]);
			overrides.body = { kind: "none" };
		}
	}
	return overrides;
}

async function readStoredRequestBody(service: HienaService, flow: FlowRecord): Promise<Buffer | null> {
	if (flow.request.body === null) return null;
	if (flow.request.body.truncated) {
		throw new HienaError("invalid_arguments", "Stored request body was truncated and cannot be replayed");
	}
	if (flow.request.body.hash === null) {
		throw new HienaError("invalid_arguments", "Stored request body is unavailable and cannot be replayed");
	}
	const bytes = await service.engagement().artifacts.read(flow.request.body.hash);
	if (bytes === null) throw new HienaError("invalid_arguments", "Stored request body artifact is missing");
	return bytes;
}

type ReplayAuth = { kind: "inherit" } | { kind: "none" } | { kind: "credential"; name: string };

function parseReplayAuth(value: unknown): ReplayAuth {
	if (value === undefined) return { kind: "inherit" };
	const record = expectRecord(value, "auth");
	const kind = requireEnum(record.kind, ["inherit", "none", "credential"] as const, "auth.kind");
	if (kind === "credential") {
		expectRecord(record, "auth", ["kind", "name"]);
		return { kind: "credential", name: requireString(record, "name", "auth.name") };
	}
	expectRecord(record, "auth", ["kind"]);
	return { kind };
}

function mergeCredentialHeaders(base: HeaderPair[], overrides: HeaderPair[]): HeaderPair[] {
	const result: HeaderPair[] = base.map(([name, value]) => [name, value]);
	for (const [name, value] of overrides) {
		const lower = name.toLowerCase();
		const index = result.findIndex(([existing]) => existing.toLowerCase() === lower);
		if (index === -1) result.push([name, value]);
		else result[index] = [name, value];
	}
	return result;
}

async function buildReplayRequest(
	service: HienaService,
	parent: FlowRecord,
	overrides: ReplayOverrides | undefined,
	transport: "raw" | "tab",
	auth: ReplayAuth = { kind: "inherit" },
): Promise<{ method: string; url: string; headers: HeaderPair[]; body: Buffer | null }> {
	let method = parent.request.method;
	let url = parent.request.url;
	let headers: HeaderPair[] = parent.request.headers.map(([name, value]) => [name, value]);
	let body = await readStoredRequestBody(service, parent);
	if (auth.kind === "none") {
		headers = headers.filter(([name]) => !isSensitiveHeader(name));
	} else if (auth.kind === "credential") {
		const credentialHeaders = await service.useCredential(auth.name);
		headers = mergeCredentialHeaders(
			credentialHeaders,
			headers.filter(([name]) => !isSensitiveHeader(name)),
		);
	}
	if (overrides?.method !== undefined) method = overrides.method;
	if (overrides?.url !== undefined) {
		url = normalizeHttpUrl(overrides.url).url;
	}
	if (overrides?.headers?.remove !== undefined) {
		const remove = new Set(overrides.headers.remove);
		headers = headers.filter(([name]) => !remove.has(name.toLowerCase()));
	}
	if (overrides?.headers?.set !== undefined) {
		for (const [name, value] of overrides.headers.set) {
			const lower = name.toLowerCase();
			const index = headers.findIndex(([existing]) => existing.toLowerCase() === lower);
			if (index === -1) headers.push([name, value]);
			else headers[index] = [name, value];
		}
	}
	if (overrides?.body !== undefined) {
		if (overrides.body.kind === "text") body = Buffer.from(overrides.body.text, "utf8");
		else if (overrides.body.kind === "base64") body = Buffer.from(overrides.body.data, "base64");
		else body = null;
	}
	if (transport === "tab") {
		headers = headers.filter(([name]) => !BROWSER_MANAGED_HEADERS.has(name.toLowerCase()));
	}
	return { method, url, headers, body };
}

async function handleFlowReplay(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(
		rawArgs,
		["flowId", "transport", "tab", "overrides", "auth", "redirects", "timeoutMs"],
		"flow_replay",
	);
	const flowId = requireString(args, "flowId");
	const transport =
		args.transport === undefined ? "raw" : requireEnum(args.transport, ["raw", "tab"] as const, "transport");
	const tab = optionalString(args, "tab");
	if (transport === "tab" && tab === undefined) {
		throw new HienaError("invalid_arguments", "transport: tab requires a tab");
	}
	const overrides = parseReplayOverrides(args.overrides);
	const auth = parseReplayAuth(args.auth);
	const redirects =
		args.redirects === undefined ? "manual" : requireEnum(args.redirects, ["manual", "follow"] as const, "redirects");
	const timeoutMs = clampLimit(
		optionalNumber(args, "timeoutMs"),
		LIMITS.httpTimeoutDefaultMs,
		1,
		LIMITS.httpTimeoutMaxMs,
	);
	if (transport === "tab" && redirects === "follow") {
		throw new HienaError("not_supported", "redirects: follow is not supported for browser-context requests");
	}
	const engagement = service.engagement();
	const parent = engagement.store.getFlow(flowId);
	if (parent === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
	const request = await buildReplayRequest(service, parent, overrides, transport, auth);
	if (transport === "tab") {
		const flow = await sendInTabAndRecord(
			service,
			{
				tab: tab as string,
				method: request.method,
				url: request.url,
				headers: request.headers,
				body: request.body,
				timeoutMs,
			},
			"replay",
		);
		engagement.store.setFlowParent(flow.id, parent.id);
		return jsonResult(await presentResultForFlow(service, flow));
	}
	const { final } = await runGuardedRequest(
		service,
		{
			method: request.method,
			url: request.url,
			headers: request.headers,
			body: request.body,
			redirects,
			timeoutMs,
			source: "replay",
			parentFlowId: parent.id,
		},
		context.signal === undefined ? {} : { signal: context.signal },
	);
	return jsonResult(await presentResultForFlow(service, final));
}

async function responseBodyBytes(
	service: HienaService,
	flow: FlowRecord,
): Promise<{ bytes: Buffer | null; unavailable: boolean }> {
	if (flow.response === null) return { bytes: null, unavailable: false };
	const body = flow.response.body;
	if (body === null) return { bytes: Buffer.alloc(0), unavailable: false };
	if (body.unavailable) return { bytes: null, unavailable: true };
	if (body.hash === null) return { bytes: null, unavailable: true };
	const bytes = await service.engagement().artifacts.read(body.hash);
	if (bytes === null) return { bytes: null, unavailable: true };
	return { bytes, unavailable: false };
}

async function handleFlowDiff(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["a", "b", "bodyLimit"], "flow_diff");
	const aId = requireString(args, "a");
	const bId = requireString(args, "b");
	const bodyLimit = clampLimit(optionalNumber(args, "bodyLimit"), LIMITS.diffPreviewDefault, 1, LIMITS.diffPreviewMax);
	const engagement = service.engagement();
	const flowA = engagement.store.getFlow(aId);
	if (flowA === undefined) throw new HienaError("flow_not_found", `Flow not found: ${aId}`);
	const flowB = engagement.store.getFlow(bId);
	if (flowB === undefined) throw new HienaError("flow_not_found", `Flow not found: ${bId}`);
	const bodyA = await responseBodyBytes(service, flowA);
	const bodyB = await responseBodyBytes(service, flowB);
	const extraHeaders = engagement.currentScope().policy.redaction.extraHeaders;
	const inputA = diffInputFromFlow(flowA, bodyA.bytes, bodyA.unavailable);
	const inputB = diffInputFromFlow(flowB, bodyB.bytes, bodyB.unavailable);
	const diff: FlowDiff = diffFlows(inputA, inputB, {
		isSensitiveHeader: (name) => isSensitiveHeader(name, extraHeaders),
		previewLimit: bodyLimit,
	});
	return jsonResult(diff);
}

async function handleFlowMessages(service: HienaService, rawArgs: unknown): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["flowId", "afterSeq", "limit", "previewBytes"], "flow_messages");
	const flowId = requireString(args, "flowId");
	const afterSeqRaw = optionalNumber(args, "afterSeq");
	if (afterSeqRaw !== undefined && (!Number.isInteger(afterSeqRaw) || afterSeqRaw < 0)) {
		throw new HienaError("invalid_arguments", "afterSeq must be a non-negative integer");
	}
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.wsMessagesDefault, 1, LIMITS.wsMessagesMax);
	const previewBytes = clampLimit(
		optionalNumber(args, "previewBytes"),
		LIMITS.wsPreviewDefault,
		1,
		LIMITS.wsPreviewMax,
	);
	const engagement = service.engagement();
	if (engagement.store.getFlow(flowId) === undefined) {
		throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
	}
	const afterSeq = afterSeqRaw ?? 0;
	const rows = engagement.store.listFlowMessages(flowId, afterSeq, limit);
	const messages: Array<{
		seq: number;
		direction: string;
		atMs: number;
		opcode: string;
		size: number;
		preview: string;
		truncated: boolean;
	}> = [];
	for (const row of rows) {
		let preview = "";
		let truncated = row.payloadTruncated;
		if (row.payloadHash !== null) {
			const bytes = await engagement.artifacts.read(row.payloadHash);
			if (bytes === null) {
				truncated = true;
			} else if (row.opcode === "text") {
				const text = bytes.toString("utf8");
				truncated = truncated || text.length > previewBytes;
				preview = text.slice(0, previewBytes);
			} else {
				const hex = bytes.toString("hex");
				truncated = truncated || hex.length > previewBytes;
				preview = hex.slice(0, previewBytes);
			}
		} else if (row.size > 0 && row.opcode === "binary") {
			// Non-empty binary payload without retained bytes is still a truncated frame.
			truncated = true;
		}
		messages.push({
			seq: row.seq,
			direction: row.direction,
			atMs: row.atMs,
			opcode: row.opcode,
			size: row.size,
			preview,
			truncated,
		});
	}
	const nextSeq = messages.at(-1)?.seq ?? afterSeq;
	return jsonResult({ messages, nextSeq });
}

function handleProxyStatus(service: HienaService, rawArgs: unknown): ToolResult {
	expectArgs(rawArgs, [], "proxy_status");
	const status = service.proxyStatus();
	return jsonResult({
		available: status.available,
		running: status.running,
		...(status.address === null ? {} : { address: status.address }),
		capturedFlows: status.capturedFlows,
		droppedFlows: status.droppedFlows,
		ca: { trusted: status.ca.trusted },
	});
}

// ---------------------------------------------------------------------------
// Evidence and findings
// ---------------------------------------------------------------------------

function handleEvidenceSave(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["title", "note", "flows", "artifacts"], "evidence_save");
	const title = requireString(args, "title");
	const note = requireString(args, "note");
	const flows = optionalStringArray(args, "flows", "flows") ?? [];
	const artifacts = optionalStringArray(args, "artifacts", "artifacts") ?? [];
	const refs: EvidenceRef[] = [
		...flows.map((ref) => ({ kind: "flow" as const, ref })),
		...artifacts.map((ref) => ({ kind: "artifact" as const, ref })),
	];
	const engagement = service.engagement();
	const evidence = engagement.store.createEvidence(title, note, refs);
	service.audit("agent", "evidence_created", {
		decision: "ok",
		scopeRevision: engagement.currentScope().revision,
		detail: { evidenceId: evidence.evidenceId, flows, artifacts },
	});
	return jsonResult({ evidenceId: evidence.evidenceId, digest: evidence.digest, createdAt: evidence.createdAt });
}

function handleEvidenceList(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["flowId", "findingId", "limit"], "evidence_list");
	const flowId = optionalString(args, "flowId");
	const findingId = optionalString(args, "findingId");
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
	const engagement = service.engagement();
	const items: PresentedEvidence[] = engagement.store
		.listEvidence({
			...(flowId === undefined ? {} : { flowId }),
			...(findingId === undefined ? {} : { findingId }),
			limit,
		})
		.map(presentEvidence);
	return jsonResult({ items });
}

function parseSeverity(value: unknown): FindingSeverity {
	return requireEnum(value, SEVERITIES, "severity");
}

function handleFindingCreate(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(
		rawArgs,
		["title", "severity", "category", "cwe", "targetUrl", "summary", "steps", "evidenceIds"],
		"finding_create",
	);
	const title = requireString(args, "title");
	const severity = parseSeverity(args.severity);
	const category = optionalString(args, "category");
	const cwe = optionalString(args, "cwe");
	const targetUrl = optionalString(args, "targetUrl");
	const summary = requireString(args, "summary");
	const steps = requireStringArray(args, "steps", "steps");
	const evidenceIds = optionalStringArray(args, "evidenceIds", "evidenceIds");
	const engagement = service.engagement();
	const finding = engagement.store.createFinding({
		title,
		severity,
		...(category === undefined ? {} : { category }),
		...(cwe === undefined ? {} : { cwe }),
		...(targetUrl === undefined ? {} : { targetUrl }),
		summary,
		steps,
		...(evidenceIds === undefined ? {} : { evidenceIds }),
	});
	service.audit("agent", "finding_created", {
		decision: "ok",
		scopeRevision: engagement.currentScope().revision,
		detail: { findingId: finding.findingId },
	});
	return jsonResult(presentFinding(finding));
}

function handleFindingUpdate(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["findingId", "patch", "addEvidence", "removeEvidence"], "finding_update");
	const findingId = requireString(args, "findingId");
	const engagement = service.engagement();
	const before = engagement.store.getFinding(findingId);
	if (before === undefined) throw new HienaError("finding_not_found", `Finding not found: ${findingId}`);
	const patchRecord = optionalRecord(args, "patch", "patch", [
		"title",
		"severity",
		"category",
		"cwe",
		"targetUrl",
		"summary",
		"steps",
		"status",
	]);
	const patch: {
		title?: string;
		severity?: FindingSeverity;
		category?: string;
		cwe?: string;
		targetUrl?: string;
		summary?: string;
		steps?: string[];
		status?: "hypothesis" | "reproduced" | "rejected";
	} = {};
	if (patchRecord !== undefined) {
		if (patchRecord.status !== undefined) {
			if (patchRecord.status === "verified") {
				throw new HienaError("invalid_arguments", "verified is set only by finding_verify");
			}
			if (
				patchRecord.status !== "hypothesis" &&
				patchRecord.status !== "reproduced" &&
				patchRecord.status !== "rejected"
			) {
				throw new HienaError("invalid_arguments", "Invalid finding status");
			}
			patch.status = patchRecord.status;
		}
		if (patchRecord.title !== undefined) patch.title = requireString(patchRecord, "title", "patch.title");
		if (patchRecord.severity !== undefined) patch.severity = parseSeverity(patchRecord.severity);
		if (patchRecord.category !== undefined) patch.category = requireString(patchRecord, "category", "patch.category");
		if (patchRecord.cwe !== undefined) patch.cwe = requireString(patchRecord, "cwe", "patch.cwe");
		if (patchRecord.targetUrl !== undefined)
			patch.targetUrl = requireString(patchRecord, "targetUrl", "patch.targetUrl");
		if (patchRecord.summary !== undefined) patch.summary = requireString(patchRecord, "summary", "patch.summary");
		if (patchRecord.steps !== undefined) patch.steps = requireStringArray(patchRecord, "steps", "patch.steps");
	}
	const addEvidence = optionalStringArray(args, "addEvidence", "addEvidence");
	const removeEvidence = optionalStringArray(args, "removeEvidence", "removeEvidence");
	const updated = engagement.store.updateFinding({
		findingId,
		patch,
		...(addEvidence === undefined ? {} : { addEvidence }),
		...(removeEvidence === undefined ? {} : { removeEvidence }),
	});
	if (updated.status !== before.status) {
		service.audit("agent", "finding_status_changed", {
			decision: "ok",
			scopeRevision: engagement.currentScope().revision,
			detail: { findingId, from: before.status, to: updated.status },
		});
	}
	return jsonResult(presentFinding(updated));
}

function handleFindingGet(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["findingId"], "finding_get");
	const findingId = requireString(args, "findingId");
	const finding = service.engagement().store.getFinding(findingId);
	if (finding === undefined) throw new HienaError("finding_not_found", `Finding not found: ${findingId}`);
	return jsonResult(presentFinding(finding));
}

function handleFindingList(service: HienaService, rawArgs: unknown): ToolResult {
	const args = expectArgs(rawArgs, ["filter", "limit", "cursor"], "finding_list");
	const filterRecord = optionalRecord(args, "filter", "filter", ["status", "severity", "text"]);
	const filter: { status?: FindingStatus; severity?: FindingSeverity; text?: string } = {};
	if (filterRecord !== undefined) {
		if (filterRecord.status !== undefined)
			filter.status = requireEnum(filterRecord.status, FINDING_STATUSES, "filter.status");
		if (filterRecord.severity !== undefined) filter.severity = parseSeverity(filterRecord.severity);
		if (filterRecord.text !== undefined) filter.text = requireString(filterRecord, "text", "filter.text");
	}
	optionalString(args, "cursor");
	const limit = clampLimit(optionalNumber(args, "limit"), LIMITS.flowSearchRows, 1, LIMITS.flowSearchRowsMax);
	const items = service.engagement().store.listFindings(filter, limit).map(presentFinding);
	return jsonResult({ items });
}

function parseValidationCheck(rawCheck: unknown): ValidationCheck {
	const check = expectRecord(rawCheck, "check");
	const kind = requireEnum(
		check.kind,
		["status", "header_contains", "body_contains", "json_equals"] as const,
		"check.kind",
	);
	if (kind === "status") {
		expectRecord(check, "check", ["kind", "equals"]);
		const equals = check.equals;
		if (typeof equals !== "number" || !Number.isInteger(equals)) {
			throw new HienaError("invalid_arguments", "check.equals must be an integer status code");
		}
		return { kind: "status", equals };
	}
	if (kind === "header_contains") {
		expectRecord(check, "check", ["kind", "name", "value"]);
		return {
			kind: "header_contains",
			name: requireString(check, "name", "check.name"),
			value: requireString(check, "value", "check.value"),
		};
	}
	if (kind === "body_contains") {
		expectRecord(check, "check", ["kind", "text"]);
		return { kind: "body_contains", text: requireString(check, "text", "check.text") };
	}
	expectRecord(check, "check", ["kind", "pointer", "value"]);
	const pointer = requireString(check, "pointer", "check.pointer");
	if (pointer !== "" && !pointer.startsWith("/")) {
		throw new HienaError("invalid_arguments", "check.pointer must be empty or start with / (RFC 6901)");
	}
	if (!("value" in check)) throw new HienaError("invalid_arguments", "check.value is required");
	return { kind: "json_equals", pointer, value: check.value as JsonValue };
}

function deepEqualJson(a: unknown, b: unknown): boolean {
	if (a === b) return true;
	if (a === null || b === null || typeof a !== "object" || typeof b !== "object") return false;
	if (Array.isArray(a) !== Array.isArray(b)) return false;
	if (Array.isArray(a) && Array.isArray(b)) {
		if (a.length !== b.length) return false;
		for (let index = 0; index < a.length; index++) {
			if (!deepEqualJson(a[index], b[index])) return false;
		}
		return true;
	}
	const aRecord = a as Record<string, unknown>;
	const bRecord = b as Record<string, unknown>;
	const aKeys = Object.keys(aRecord);
	const bKeys = Object.keys(bRecord);
	if (aKeys.length !== bKeys.length) return false;
	for (const key of aKeys) {
		if (!Object.hasOwn(bRecord, key)) return false;
		if (!deepEqualJson(aRecord[key], bRecord[key])) return false;
	}
	return true;
}

function resolveJsonPointer(root: unknown, pointer: string): { found: boolean; value: unknown } {
	if (pointer === "") return { found: true, value: root };
	const tokens = pointer
		.slice(1)
		.split("/")
		.map((token) => token.replace(/~1/g, "/").replace(/~0/g, "~"));
	let current: unknown = root;
	for (const token of tokens) {
		if (Array.isArray(current)) {
			if (!/^\d+$/.test(token)) return { found: false, value: undefined };
			const index = Number(token);
			if (index >= current.length) return { found: false, value: undefined };
			current = current[index];
		} else if (typeof current === "object" && current !== null) {
			const record = current as Record<string, unknown>;
			if (!Object.hasOwn(record, token)) return { found: false, value: undefined };
			current = record[token];
		} else {
			return { found: false, value: undefined };
		}
	}
	return { found: true, value: current };
}

async function evaluateValidationCheck(
	service: HienaService,
	flow: FlowRecord,
	check: ValidationCheck,
): Promise<{ passed: boolean; detail: string }> {
	if (flow.error !== null || flow.response === null) {
		return { passed: false, detail: `Replayed request failed: ${flow.error?.message ?? "no response"}` };
	}
	if (check.kind === "status") {
		const passed = flow.response.status === check.equals;
		return {
			passed,
			detail: passed
				? `status equals ${check.equals}`
				: `status ${flow.response.status ?? "null"} did not equal ${check.equals}`,
		};
	}
	if (check.kind === "header_contains") {
		const wanted = check.name.toLowerCase();
		const values = flow.response.headers.filter(([name]) => name.toLowerCase() === wanted).map(([, value]) => value);
		const passed = values.some((value) => value.includes(check.value));
		return {
			passed,
			detail: passed
				? `header ${wanted} contained the expected value`
				: `header ${wanted} did not contain the expected value`,
		};
	}
	const body = await responseBodyBytes(service, flow);
	if (body.bytes === null) {
		return { passed: false, detail: "response body is unavailable" };
	}
	const text = body.bytes.toString("utf8");
	if (check.kind === "body_contains") {
		const passed = text.includes(check.text);
		return {
			passed,
			detail: passed
				? "response body contained the expected text"
				: "response body did not contain the expected text",
		};
	}
	let parsed: unknown;
	try {
		parsed = JSON.parse(text);
	} catch {
		return { passed: false, detail: "response body is not valid JSON" };
	}
	const resolved = resolveJsonPointer(parsed, check.pointer);
	if (!resolved.found) {
		return { passed: false, detail: `JSON pointer ${check.pointer || "/"} was not found` };
	}
	const passed = deepEqualJson(resolved.value, check.value);
	return {
		passed,
		detail: passed
			? `JSON pointer ${check.pointer || "/"} matched`
			: `JSON pointer ${check.pointer || "/"} did not match`,
	};
}

async function handleFindingVerify(
	service: HienaService,
	rawArgs: unknown,
	context: ToolCallContext,
): Promise<ToolResult> {
	const args = expectArgs(rawArgs, ["findingId", "flowId", "check"], "finding_verify");
	const findingId = requireString(args, "findingId");
	const flowId = requireString(args, "flowId");
	const check = parseValidationCheck(args.check);
	const engagement = service.engagement();
	const finding = engagement.store.getFinding(findingId);
	if (finding === undefined) throw new HienaError("finding_not_found", `Finding not found: ${findingId}`);
	const sourceFlow = engagement.store.getFlow(flowId);
	if (sourceFlow === undefined) throw new HienaError("flow_not_found", `Flow not found: ${flowId}`);
	const request = await buildReplayRequest(service, sourceFlow, undefined, "raw");
	const { final } = await runGuardedRequest(
		service,
		{
			method: request.method,
			url: request.url,
			headers: request.headers,
			body: request.body,
			redirects: "manual",
			timeoutMs: LIMITS.httpTimeoutDefaultMs,
			source: "replay",
			parentFlowId: sourceFlow.id,
		},
		context.signal === undefined ? {} : { signal: context.signal },
	);
	const evaluation = await evaluateValidationCheck(service, final, check);
	const validation = engagement.store.insertValidation({
		findingId,
		sourceFlowId: flowId,
		replayFlowId: final.id,
		check,
		passed: evaluation.passed,
		detail: evaluation.detail,
	});
	const updated = engagement.store.getFinding(findingId);
	if (updated === undefined) throw new HienaError("internal", "Finding disappeared after validation");
	service.audit("agent", "finding_verified", {
		decision: evaluation.passed ? "ok" : "error",
		errorCode: evaluation.passed ? null : "internal",
		scopeRevision: engagement.currentScope().revision,
		detail: {
			findingId,
			validationId: validation.validationId,
			replayFlowId: final.id,
			passed: evaluation.passed,
		},
	});
	return jsonResult({
		passed: evaluation.passed,
		validationId: validation.validationId,
		replayFlowId: final.id,
		findingId,
		status: updated.status,
		detail: evaluation.detail,
	});
}
