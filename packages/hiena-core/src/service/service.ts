// Hiena service: engagement lifecycle, scope/rate admission, browser lifetime, audit, and tool dispatch.

import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type BrowserCapturedFlow, BrowserController, type BrowserWsMessage } from "../browser/controller.ts";
import { type Engagement, getActiveEngagementId, openEngagement } from "../engagement.ts";
import { HienaError, toHienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import { type HienaPaths, resolveHienaPaths } from "../paths.ts";
import { ensureCaFiles, findMitmdump, readCaInfo, type SecurityRunner, trustCa, untrustCa } from "../proxy/ca.ts";
import {
	type ProxyFlowEnvelopeInput,
	ProxyManager,
	type ProxyManagerStatus,
	type ProxyWsMessageInput,
} from "../proxy/proxy-manager.ts";
import { checkScopeUrl, type ResolveHost, type ScopeCheck } from "../scope/check.ts";
import type { NormalizedUrl } from "../scope/policy.ts";
import { RateLimiter } from "../scope/rate-limit.ts";
import { recordExchange } from "../store/flow-recorder.ts";
import { redactToolArgs } from "../store/redaction.ts";
import type { JsonValue } from "../store/types.ts";
import type { ToolResult } from "./protocol.ts";
import { dispatchToolHandler } from "./tools.ts";

/** Options for constructing a service (tests inject resolver/paths/Chrome). */
export interface HienaServiceOptions {
	paths?: HienaPaths;
	resolveHost?: ResolveHost;
	chromeExecutable?: string;
	headless?: boolean;
	proxyServer?: string;
	mitmdumpPath?: string;
	securityRunner?: SecurityRunner;
}

/** Context for one tool call. */
export interface ToolCallContext {
	sessionId?: string;
	toolCallId?: string;
	signal?: AbortSignal;
}

/** Admission result for an active action. */
export type ActionAdmission =
	| {
			kind: "allowed";
			url: NormalizedUrl;
			addresses: string[];
			scopeRevision: number;
			release: () => void;
	  }
	| { kind: "dns_failure"; url: NormalizedUrl; message: string; scopeRevision: number };

/** Audit fields accepted by the service audit helper. */
export interface AuditFields {
	decision?: string;
	errorCode?: string | null;
	scopeRevision?: number | null;
	detail?: Record<string, unknown>;
	sessionId?: string | null;
	toolCallId?: string | null;
	argsRedactedJson?: string | null;
}

/** The Hiena service core, independent of transport. */
export class HienaService {
	readonly paths: HienaPaths;
	private readonly options: HienaServiceOptions;
	private engagementCache: Engagement | null = null;
	private browserController: BrowserController | null = null;
	private proxyManager: ProxyManager | null = null;
	private limiter: RateLimiter | null = null;
	private limiterLimitsKey = "";

	constructor(options: HienaServiceOptions = {}) {
		this.options = options;
		this.paths = options.paths ?? resolveHienaPaths();
	}

	/** The current engagement; throws engagement_missing when none is active. */
	engagement(): Engagement {
		if (this.engagementCache === null) {
			throw new HienaError(
				"engagement_missing",
				"No active engagement. Run `hiena init <name>` or `hiena use <id>`.",
			);
		}
		return this.engagementCache;
	}

	/** Loads the active engagement, switching resources if the active id changed. */
	async refreshEngagement(): Promise<Engagement> {
		let id: string;
		try {
			id = getActiveEngagementId(this.paths);
		} catch (error) {
			await this.releaseResources();
			throw toHienaError(error);
		}
		if (this.engagementCache !== null && this.engagementCache.id === id) return this.engagementCache;
		await this.releaseResources();
		const engagement = openEngagement(this.paths, id);
		this.engagementCache = engagement;
		const scope = engagement.currentScope();
		this.limiter = new RateLimiter(scope.policy.limits);
		this.limiterLimitsKey = JSON.stringify(scope.policy.limits);
		return engagement;
	}

	private async releaseResources(): Promise<void> {
		const browser = this.browserController;
		this.browserController = null;
		if (browser !== null) await browser.close().catch(() => undefined);
		const proxy = this.proxyManager;
		this.proxyManager = null;
		if (proxy !== null) await proxy.close().catch(() => undefined);
		const engagement = this.engagementCache;
		this.engagementCache = null;
		this.limiter = null;
		this.limiterLimitsKey = "";
		if (engagement !== null) engagement.close();
	}

	/** Lazily launches the engagement's dedicated Chrome. */
	async getBrowser(): Promise<BrowserController> {
		const engagement = this.engagement();
		if (this.browserController !== null) {
			if (!this.browserController.isClosed) return this.browserController;
			const old = this.browserController;
			this.browserController = null;
			await old.close().catch(() => undefined);
		}
		const scope = engagement.currentScope();
		const profileId = scope.policy.browser.profileId;
		const profileDir = join(this.paths.profilesDir, profileId);
		const capturedEngagement = engagement;
		const proxyServer = this.options.proxyServer ?? this.proxyManager?.proxyUrl ?? undefined;
		const browser = await BrowserController.launch({
			profileDir,
			...(this.options.chromeExecutable === undefined ? {} : { executablePath: this.options.chromeExecutable }),
			headless: this.options.headless ?? process.env.HIENA_CHROME_HEADLESS === "1",
			...(proxyServer === undefined ? {} : { proxyServer }),
			checkNavigation: async (rawUrl, method) => {
				if (this.engagementCache !== capturedEngagement) {
					return { kind: "denied", reason: "not_in_scope", message: "Engagement changed", url: rawUrl };
				}
				const policy = capturedEngagement.currentScope().policy;
				return await checkScopeUrl(policy, rawUrl, method, { resolveHost: this.options.resolveHost });
			},
			subresourcePolicy: () => capturedEngagement.currentScope().policy.browser.subresourcePolicy,
			onSubresourceBlocked: (url, message) => {
				try {
					capturedEngagement.store.appendAudit({
						at: Date.now(),
						actor: "agent",
						action: "browser_subresource_blocked",
						decision: "denied",
						errorCode: "scope_denied",
						scopeRevision: capturedEngagement.currentScope().revision,
						detail: { url, message },
					});
				} catch {
					// audit failure must not break the CDP guard
				}
			},
			onFlow: async (capture) => await this.recordBrowserFlow(capturedEngagement, capture),
			onFlowMessage: async (flowId, message) =>
				await this.recordBrowserWsMessage(capturedEngagement, flowId, message),
		});
		browser.onClose(() => {
			if (this.browserController === browser) this.browserController = null;
		});
		this.browserController = browser;
		return browser;
	}

	/** Returns the current proxy manager snapshot (creating the manager object lazily). */
	proxyStatus(): ProxyManagerStatus {
		const engagement = this.engagement();
		return this.proxyManagerFor(engagement).status();
	}

	/** Removes unreferenced artifacts and their rows from the active engagement. */
	async gc(): Promise<{ removedArtifacts: number; removedBytes: number }> {
		const engagement = this.engagement();
		const rows = engagement.store.listUnreferencedArtifacts();
		let removedArtifacts = 0;
		let removedBytes = 0;
		for (const row of rows) {
			await engagement.artifacts.remove(row.hash);
			engagement.store.deleteArtifactRow(row.hash);
			removedArtifacts += 1;
			removedBytes += row.size;
		}
		return { removedArtifacts, removedBytes };
	}

	private proxyManagerFor(engagement: Engagement): ProxyManager {
		if (this.proxyManager !== null && this.engagementCache === engagement) return this.proxyManager;
		const addonPath = fileURLToPath(new URL("../../sidecars/mitmproxy/addon.py", import.meta.url));
		const manager = new ProxyManager({
			paths: this.paths,
			engagementId: engagement.id,
			addonPath,
			confdir: this.paths.proxyConfDir,
			...(this.options.mitmdumpPath === undefined ? {} : { mitmdumpPath: this.options.mitmdumpPath }),
			bindings: {
				recordFlow: async (flow) => await this.recordProxyFlow(engagement, flow),
				recordWsMessage: async (flowId, message) => await this.recordProxyWsMessage(engagement, flowId, message),
				capturedFlowCount: () => engagement.store.countFlowsBySource("proxy"),
				onCaptureDropped: (delta, reason) => {
					try {
						engagement.store.appendAudit({
							at: Date.now(),
							actor: "system",
							action: "capture_dropped",
							decision: "dropped",
							scopeRevision: engagement.currentScope().revision,
							detail: { source: "proxy", count: delta, reason },
						});
					} catch {
						// an engagement switch may have closed the store
					}
				},
				onLifecycle: (event, detail) => {
					try {
						engagement.store.appendAudit({
							at: Date.now(),
							actor: "system",
							action: event === "exited" ? "proxy_exited" : "proxy_handshake_failed",
							decision: "error",
							scopeRevision: engagement.currentScope().revision,
							detail,
						});
					} catch {
						// an engagement switch may have closed the store
					}
				},
			},
		});
		this.proxyManager = manager;
		return manager;
	}

	private async recordProxyFlow(engagement: Engagement, flow: ProxyFlowEnvelopeInput): Promise<string> {
		const scope = engagement.currentScope();
		const requestBody = flow.request.bodyBase64 === null ? null : Buffer.from(flow.request.bodyBase64, "base64");
		const responseBody = flow.response?.bodyBase64 == null ? null : Buffer.from(flow.response.bodyBase64, "base64");
		const recorded = await recordExchange(
			engagement.store,
			engagement.artifacts,
			{
				source: "proxy",
				startedAt: flow.startedAt,
				durationMs: flow.durationMs,
				scopeRevision: scope.revision,
				request: {
					method: flow.request.method,
					url: flow.request.url,
					httpVersion: flow.request.httpVersion,
					headers: flow.request.headers,
					body: requestBody,
					...(flow.request.bodySize === null ? {} : { bodySize: flow.request.bodySize }),
					bodyTruncated: flow.request.bodyTruncated,
				},
				response:
					flow.response === null
						? null
						: {
								status: flow.response.status,
								httpVersion: flow.response.httpVersion,
								mime: flow.response.mime,
								headers: flow.response.headers,
								body: responseBody,
								...(flow.response.bodySize === null ? {} : { bodySize: flow.response.bodySize }),
								bodyTruncated: flow.response.bodyTruncated,
							},
				error: flow.error,
			},
			LIMITS.captureBodyHttpMax,
		);
		return recorded.id;
	}

	private async recordProxyWsMessage(
		engagement: Engagement,
		flowId: string,
		message: ProxyWsMessageInput,
	): Promise<void> {
		const bytes = message.bodyBase64 === null ? null : Buffer.from(message.bodyBase64, "base64");
		const truncated = message.truncated || (bytes !== null && bytes.length > LIMITS.captureBodyHttpMax);
		const retained =
			bytes === null
				? null
				: bytes.length > LIMITS.captureBodyHttpMax
					? bytes.subarray(0, LIMITS.captureBodyHttpMax)
					: bytes;
		let payloadHash: string | null = null;
		if (retained !== null && retained.length > 0) {
			const mime = message.opcode === "text" ? "text/plain" : "application/octet-stream";
			const stored = await engagement.artifacts.store(retained, mime);
			engagement.store.recordArtifact(stored.hash, stored.size, mime);
			payloadHash = stored.hash;
		}
		engagement.store.insertFlowMessage({
			flowId,
			direction: message.direction,
			atMs: message.atMs,
			opcode: message.opcode,
			size: message.size,
			payloadHash,
			payloadTruncated: truncated || message.truncated,
		});
	}

	private async recordBrowserWsMessage(
		engagement: Engagement,
		flowId: string,
		message: BrowserWsMessage,
	): Promise<void> {
		const truncated = message.truncated || message.payload.length > LIMITS.captureBodyCdpMax;
		const retained = truncated ? message.payload.subarray(0, LIMITS.captureBodyCdpMax) : message.payload;
		let payloadHash: string | null = null;
		if (retained.length > 0) {
			const mime = message.opcode === "text" ? "text/plain" : "application/octet-stream";
			const stored = await engagement.artifacts.store(retained, mime);
			engagement.store.recordArtifact(stored.hash, stored.size, mime);
			payloadHash = stored.hash;
		}
		engagement.store.insertFlowMessage({
			flowId,
			direction: message.direction,
			atMs: message.atMs,
			opcode: message.opcode,
			size: message.size,
			payloadHash,
			payloadTruncated: truncated,
		});
	}

	/** Returns the current browser controller without launching one. */
	peekBrowser(): BrowserController | null {
		if (this.browserController === null || this.browserController.isClosed) return null;
		return this.browserController;
	}

	private async recordBrowserFlow(engagement: Engagement, capture: BrowserCapturedFlow): Promise<string> {
		try {
			const scope = engagement.currentScope();
			const flow = await recordExchange(
				engagement.store,
				engagement.artifacts,
				{
					source: "browser",
					tabId: capture.tabId,
					startedAt: capture.startedAt,
					durationMs: capture.durationMs,
					scopeRevision: scope.revision,
					request: capture.request,
					response: capture.response,
					error: capture.error,
				},
				LIMITS.captureBodyCdpMax,
			);
			return flow.id;
		} catch (error) {
			try {
				engagement.store.appendAudit({
					at: Date.now(),
					actor: "system",
					action: "capture_dropped",
					decision: "error",
					errorCode: "internal",
					detail: { source: "browser", message: error instanceof Error ? error.message : String(error) },
				});
			} catch {
				// The engagement may have been closed during a switch.
			}
			throw error;
		}
	}

	/** Scope-only check for one hop (used by redirects and the browser navigation guard). */
	async checkHop(rawUrl: string, method: string): Promise<ScopeCheck> {
		const engagement = this.engagement();
		const scope = engagement.currentScope();
		return await checkScopeUrl(scope.policy, rawUrl, method, { resolveHost: this.options.resolveHost });
	}

	/** Admits one active action: scope check (with DNS/private address policy) and rate limits. */
	async admitAction(rawUrl: string, method: string): Promise<ActionAdmission> {
		const engagement = this.engagement();
		const scope = engagement.currentScope();
		const check = await checkScopeUrl(scope.policy, rawUrl, method, { resolveHost: this.options.resolveHost });
		if (check.kind === "denied") {
			throw new HienaError("scope_denied", check.message, {
				reason: check.reason,
				url: check.url,
				...(check.ruleId === undefined ? {} : { ruleId: check.ruleId }),
			});
		}
		if (check.kind === "dns_failure") {
			return { kind: "dns_failure", url: check.url, message: check.message, scopeRevision: scope.revision };
		}
		if (this.limiter === null) throw new HienaError("internal", "Rate limiter is not initialized");
		const limitsKey = JSON.stringify(scope.policy.limits);
		if (limitsKey !== this.limiterLimitsKey) {
			this.limiter.updateLimits(scope.policy.limits);
			this.limiterLimitsKey = limitsKey;
		}
		const admission = this.limiter.tryAcquire(check.url.host);
		if (admission.kind === "denied") {
			throw new HienaError("rate_limited", `Rate limit exceeded for ${check.url.host}`, {
				retryAfterMs: admission.retryAfterMs,
				url: check.url.url,
				host: check.url.host,
			});
		}
		return {
			kind: "allowed",
			url: check.url,
			addresses: check.addresses,
			scopeRevision: scope.revision,
			release: admission.release,
		};
	}

	/** Appends an audit event to the active engagement, if any. */
	audit(actor: "agent" | "user" | "system", action: string, fields: AuditFields = {}): void {
		const engagement = this.engagementCache;
		if (engagement === null) return;
		engagement.store.appendAudit({
			at: Date.now(),
			actor,
			action,
			sessionId: fields.sessionId ?? null,
			toolCallId: fields.toolCallId ?? null,
			argsRedactedJson: fields.argsRedactedJson ?? null,
			decision: fields.decision ?? null,
			errorCode: fields.errorCode ?? null,
			scopeRevision: fields.scopeRevision ?? null,
			detail: fields.detail ?? null,
		});
	}

	/** Refreshes the active engagement and dispatches one model tool call with audit. */
	async dispatchTool(tool: string, args: unknown, context: ToolCallContext = {}): Promise<ToolResult> {
		const startedAt = Date.now();
		const engagement = await this.refreshEngagement();
		const scope = engagement.currentScope();
		const extraHeaders = scope.policy.redaction.extraHeaders;
		const scopeRevision = scope.revision;
		let result: ToolResult | undefined;
		let failure: HienaError | undefined;
		let decision = "ok";
		try {
			result = await dispatchToolHandler(this, tool, args, context);
		} catch (error) {
			failure = toHienaError(error);
			decision = failure.code === "scope_denied" || failure.code === "rate_limited" ? "denied" : "error";
		}
		if (failure !== undefined && failure.code === "scope_denied") {
			try {
				this.audit("agent", "scope_denied", {
					decision: "denied",
					errorCode: "scope_denied",
					scopeRevision,
					detail: { tool, ...(failure.details ?? {}) },
				});
			} catch {
				// The tool_call audit below still records the failure.
			}
		}
		if (failure !== undefined && failure.code === "rate_limited") {
			try {
				this.audit("agent", "rate_limited", {
					decision: "denied",
					errorCode: "rate_limited",
					scopeRevision,
					detail: { tool, ...(failure.details ?? {}) },
				});
			} catch {
				// The tool_call audit below still records the failure.
			}
		}
		const argsRedactedJson = redactAuditArgs(args, extraHeaders);
		try {
			engagement.store.appendAudit({
				at: Date.now(),
				actor: "agent",
				action: "tool_call",
				sessionId: context.sessionId ?? null,
				toolCallId: context.toolCallId ?? null,
				argsRedactedJson,
				decision,
				errorCode: failure?.code ?? null,
				scopeRevision,
				detail: { tool, durationMs: Date.now() - startedAt },
			});
		} catch (auditError) {
			if (failure === undefined) throw toHienaError(auditError);
		}
		if (failure !== undefined) throw failure;
		if (result === undefined) throw new HienaError("internal", "Tool produced no result");
		return result;
	}

	/** Runs a control action (CLI user actions). */
	async handleControl(action: string, args?: unknown): Promise<JsonValue> {
		if (action === "resume_user_wait") {
			await this.refreshEngagement();
			const resumed = this.peekBrowser()?.resumeUserWait() ?? 0;
			this.audit("user", "browser_user_wait_resumed", { decision: "ok", detail: { resumed } });
			return { resumed };
		}
		if (action === "browser_start") {
			await this.refreshEngagement();
			await this.getBrowser();
			this.audit("user", "browser_started", { decision: "ok" });
			return { running: true, tabs: this.peekBrowser()?.tabCount() ?? 0 };
		}
		if (action === "browser_status") {
			await this.refreshEngagement();
			const browser = this.peekBrowser();
			return { running: browser !== null, tabs: browser?.tabCount() ?? 0 };
		}
		if (action === "browser_stop") {
			await this.refreshEngagement();
			const browser = this.browserController;
			const wasRunning = browser !== null && !browser.isClosed;
			this.browserController = null;
			if (browser !== null) await browser.close().catch(() => undefined);
			this.audit("user", "browser_stopped", { decision: "ok", detail: { wasRunning } });
			return { stopped: wasRunning };
		}
		if (action === "proxy_start") {
			const engagement = await this.refreshEngagement();
			const port = controlProxyPort(args);
			const manager = this.proxyManagerFor(engagement);
			const status = await manager.start(port);
			this.audit("user", "proxy_started", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { port: status.port, address: status.address },
			});
			return controlJson(status);
		}
		if (action === "proxy_stop") {
			const engagement = await this.refreshEngagement();
			const manager = this.proxyManager;
			const stopped = manager === null ? false : await manager.stop();
			this.audit("user", "proxy_stopped", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { stopped },
			});
			return { stopped };
		}
		if (action === "proxy_status") {
			await this.refreshEngagement();
			return controlJson(this.proxyStatus());
		}
		if (action === "proxy_ensure_ca") {
			await this.refreshEngagement();
			const executable = this.mitmdumpExecutable();
			await ensureCaFiles(this.paths.proxyConfDir, executable);
			return controlJson(this.proxyStatus());
		}
		if (action === "proxy_trust_ca") {
			const engagement = await this.refreshEngagement();
			const executable = this.mitmdumpExecutable();
			await ensureCaFiles(this.paths.proxyConfDir, executable);
			const info = trustCa(this.paths.proxyConfDir, this.options.securityRunner);
			this.audit("user", "ca_trusted", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { fingerprint: info.fingerprint256 },
			});
			return { trusted: info.trusted, fingerprint: info.fingerprint256, certPath: info.certPath };
		}
		if (action === "proxy_untrust_ca") {
			const engagement = await this.refreshEngagement();
			const before = readCaInfo(this.paths.proxyConfDir);
			if (before === null) return { trusted: false, removed: false };
			const after = untrustCa(this.paths.proxyConfDir, this.options.securityRunner);
			this.audit("user", "ca_untrusted", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { fingerprint: before.fingerprint256, removed: before.trusted },
			});
			return { trusted: after?.trusted ?? false, removed: before.trusted };
		}
		if (action === "gc") {
			const engagement = await this.refreshEngagement();
			const result = await this.gc();
			this.audit("user", "gc", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { ...result },
			});
			return { ...result };
		}
		throw new HienaError("not_supported", `Unknown control action: ${action}`);
	}

	private mitmdumpExecutable(): string {
		const executable = this.options.mitmdumpPath ?? findMitmdump();
		if (executable === null) {
			throw new HienaError(
				"proxy_unavailable",
				"mitmdump not found. Install mitmproxy (Homebrew, pipx, or a venv) or set HIENA_MITMDUMP_PATH.",
			);
		}
		return executable;
	}

	/** Closes browser and engagement resources. */
	async close(): Promise<void> {
		await this.releaseResources();
	}
}

function controlProxyPort(args: unknown): number | undefined {
	if (args === undefined || args === null) return undefined;
	if (typeof args !== "object" || Array.isArray(args)) {
		throw new HienaError("invalid_arguments", "Control arguments must be an object");
	}
	const record = args as Record<string, unknown>;
	for (const key of Object.keys(record)) {
		if (key !== "port") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
	}
	const port = record.port;
	if (port === undefined) return undefined;
	if (typeof port !== "number" || !Number.isInteger(port) || port < 1 || port > 65535) {
		throw new HienaError("invalid_arguments", "port must be an integer 1-65535");
	}
	return port;
}

function controlJson(value: unknown): JsonValue {
	return value as JsonValue;
}

function redactAuditArgs(args: unknown, extraHeaders: readonly string[]): string {
	let json: string;
	try {
		json = JSON.stringify(redactToolArgs(args, extraHeaders)) ?? "null";
	} catch {
		json = JSON.stringify({ unserializable: true });
	}
	if (json.length <= LIMITS.auditArgsMaxChars) return json;
	return JSON.stringify({ truncated: true, preview: json.slice(0, LIMITS.auditArgsMaxChars) });
}
