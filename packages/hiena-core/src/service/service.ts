// Hiena service: engagement lifecycle, scope/rate admission, browser lifetime, audit, and tool dispatch.

import { join } from "node:path";
import { type BrowserCapturedFlow, BrowserController } from "../browser/controller.ts";
import { type Engagement, getActiveEngagementId, openEngagement } from "../engagement.ts";
import { HienaError, toHienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import { type HienaPaths, resolveHienaPaths } from "../paths.ts";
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
		const browser = await BrowserController.launch({
			profileDir,
			...(this.options.chromeExecutable === undefined ? {} : { executablePath: this.options.chromeExecutable }),
			headless: this.options.headless ?? process.env.HIENA_CHROME_HEADLESS === "1",
			...(this.options.proxyServer === undefined ? {} : { proxyServer: this.options.proxyServer }),
			checkNavigation: async (rawUrl, method) => {
				if (this.engagementCache !== capturedEngagement) {
					return { kind: "denied", reason: "not_in_scope", message: "Engagement changed", url: rawUrl };
				}
				const policy = capturedEngagement.currentScope().policy;
				return await checkScopeUrl(policy, rawUrl, method, { resolveHost: this.options.resolveHost });
			},
			onFlow: async (capture) => await this.recordBrowserFlow(capturedEngagement, capture),
		});
		browser.onClose(() => {
			if (this.browserController === browser) this.browserController = null;
		});
		this.browserController = browser;
		return browser;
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
	async handleControl(action: string): Promise<JsonValue> {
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
		throw new HienaError("not_supported", `Unknown control action: ${action}`);
	}

	/** Closes browser and engagement resources. */
	async close(): Promise<void> {
		await this.releaseResources();
	}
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
