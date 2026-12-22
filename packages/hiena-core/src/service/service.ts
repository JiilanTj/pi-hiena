// Hiena service: engagement lifecycle, scope/rate admission, browser lifetime, audit, and tool dispatch.

import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { type BrowserCapturedFlow, BrowserController, type BrowserWsMessage } from "../browser/controller.ts";
import { ExtensionBridge } from "../browser/extension-bridge.ts";
import {
	deleteCredentialSecret,
	type KeychainRunner,
	keychainAccount,
	parseCredentialSecret,
	readCredentialSecret,
	storeCredentialSecret,
	validateCredentialHeaders,
	validateCredentialProfileName,
} from "../credentials/keychain.ts";
import { type Engagement, getActiveEngagementId, openEngagement } from "../engagement.ts";
import { HienaError, toHienaError } from "../errors.ts";
import { type InspectorHandle, startInspectorServer } from "../inspector/inspector.ts";
import {
	createKnowledgeFetcher,
	type KnowledgeFetcher,
	type KnowledgeFetchRequest,
	type KnowledgeFetchResponse,
} from "../knowledge/fetcher.ts";
import { LIMITS } from "../limits.ts";
import { type HienaPaths, resolveHienaPaths } from "../paths.ts";
import { validatePayloadItems, validatePayloadSetName } from "../payloads/payload-sets.ts";
import { ensureCaFiles, findMitmdump, readCaInfo, type SecurityRunner, trustCa, untrustCa } from "../proxy/ca.ts";
import {
	type ProxyFlowEnvelopeInput,
	ProxyManager,
	type ProxyManagerStatus,
	type ProxyWsMessageInput,
} from "../proxy/proxy-manager.ts";
import { generateReport, type ReportFormat } from "../report/report.ts";
import {
	runDockerSandbox,
	type SandboxRunner,
	type SandboxRunOptions,
	type SandboxRunResult,
} from "../sandbox/runner.ts";
import { checkScopeUrl, type ResolveHost, type ScopeCheck } from "../scope/check.ts";
import { parseScopeSpecs } from "../scope/inputs.ts";
import { clonePolicy, type NormalizedUrl } from "../scope/policy.ts";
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
	keychainRunner?: KeychainRunner;
	/** Overrides the container sandbox runner (tests). */
	sandboxRunner?: SandboxRunner;
	/** Overrides the public knowledge source fetcher (tests). */
	knowledgeFetcher?: KnowledgeFetcher;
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
	private inspectorHandle: InspectorHandle | null = null;
	private extensionBridge: ExtensionBridge | null = null;
	private limiter: RateLimiter | null = null;
	private limiterLimitsKey = "";
	private readonly knowledgeFetcher: KnowledgeFetcher;

	constructor(options: HienaServiceOptions = {}) {
		this.options = options;
		this.paths = options.paths ?? resolveHienaPaths();
		this.knowledgeFetcher = options.knowledgeFetcher ?? createKnowledgeFetcher({ resolveHost: options.resolveHost });
	}

	/** Fetches one allowlisted public knowledge source response (used by knowledge_grabber). */
	async fetchKnowledge(request: KnowledgeFetchRequest): Promise<KnowledgeFetchResponse> {
		return await this.knowledgeFetcher(request);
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
		const inspector = this.inspectorHandle;
		this.inspectorHandle = null;
		if (inspector !== null) await inspector.close().catch(() => undefined);
		const bridge = this.extensionBridge;
		this.extensionBridge = null;
		if (bridge !== null) await bridge.close().catch(() => undefined);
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
		const browser = BrowserController.attach({
			profileDir,
			...(this.options.chromeExecutable === undefined ? {} : { executablePath: this.options.chromeExecutable }),
			headless: this.options.headless ?? process.env.HIENA_CHROME_HEADLESS === "1",
			...(proxyServer === undefined ? {} : { proxyServer }),
			extension: {
				sendCommand: async (shareId, method, params, timeoutMs) => {
					const bridge = this.extensionBridge;
					if (bridge === null)
						throw new HienaError("browser_unavailable", "Chrome extension bridge is not running");
					return await bridge.sendCommand(shareId, method, params, timeoutMs);
				},
				detachTab: (shareId) => {
					this.extensionBridge?.detachTab(shareId);
				},
			},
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

	/** Runs one command in the sandbox (network-none container by default; never a host shell). */
	async runSandbox(options: SandboxRunOptions): Promise<SandboxRunResult> {
		const runner = this.options.sandboxRunner ?? runDockerSandbox;
		return await runner(options);
	}

	/** Reads a credential profile's headers from the Keychain and audits `credential_used` (name only). */
	async useCredential(name: string): Promise<Array<[string, string]>> {
		const engagement = this.engagement();
		const validatedName = validateCredentialProfileName(name);
		if (!engagement.store.hasCredentialProfile(validatedName)) {
			throw new HienaError("credential_not_found", `Credential profile not found: ${validatedName}`);
		}
		const secret = readCredentialSecret(keychainAccount(engagement.id, validatedName), this.options.keychainRunner);
		if (secret === null) {
			throw new HienaError("credential_not_found", `Credential profile secret not found: ${validatedName}`);
		}
		const headers = parseCredentialSecret(secret);
		this.audit("agent", "credential_used", {
			decision: "ok",
			scopeRevision: engagement.currentScope().revision,
			detail: { name: validatedName },
		});
		return headers;
	}

	/** Returns/creates the loopback bridge for the Chrome extension. */
	private extensionBridgeFor(): ExtensionBridge {
		if (this.extensionBridge !== null) return this.extensionBridge;
		const bridge = new ExtensionBridge({
			paths: this.paths,
			onTabShared: async (info) => {
				const browser = await this.getBrowser();
				await browser.registerSharedTab({ shareId: info.shareId, url: info.url, title: info.title });
			},
			onTabUpdated: (info) => {
				this.browserController?.updateSharedTab({ shareId: info.shareId, url: info.url, title: info.title });
			},
			onTabDetached: (shareId) => {
				this.browserController?.detachSharedTab(shareId);
			},
			onCdpEvent: (shareId, method, params) => {
				this.browserController?.handleExtensionEvent(shareId, method, params);
			},
		});
		this.extensionBridge = bridge;
		return bridge;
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
		if (action === "inspector_start") {
			const engagement = await this.refreshEngagement();
			if (this.inspectorHandle !== null) {
				return controlJson({
					port: this.inspectorHandle.port,
					url: this.inspectorHandle.url,
					token: this.inspectorHandle.token,
					running: true,
				});
			}
			const controlArgs = args === undefined ? {} : expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "port") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
			}
			let port: number | undefined;
			if (controlArgs.port !== undefined) {
				if (
					typeof controlArgs.port !== "number" ||
					!Number.isInteger(controlArgs.port) ||
					controlArgs.port < 0 ||
					controlArgs.port > 65535
				) {
					throw new HienaError("invalid_arguments", "port must be an integer 0-65535");
				}
				port = controlArgs.port;
			}
			const handle = await startInspectorServer({
				getEngagement: () => this.engagement(),
				...(port === undefined ? {} : { port }),
			});
			this.inspectorHandle = handle;
			this.audit("user", "inspector_started", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { port: handle.port },
			});
			return controlJson({ port: handle.port, url: handle.url, token: handle.token, running: true });
		}
		if (action === "inspector_stop") {
			const engagement = await this.refreshEngagement();
			const handle = this.inspectorHandle;
			this.inspectorHandle = null;
			if (handle !== null) await handle.close().catch(() => undefined);
			this.audit("user", "inspector_stopped", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { stopped: handle !== null },
			});
			return { stopped: handle !== null };
		}
		if (action === "inspector_status") {
			await this.refreshEngagement();
			const handle = this.inspectorHandle;
			return handle === null
				? { running: false }
				: { running: true, port: handle.port, url: handle.url.replace(/\?token=.*$/, "") };
		}
		if (action === "chrome_pair") {
			const engagement = await this.refreshEngagement();
			const controlArgs = args === undefined ? {} : expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "port") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
			}
			let port: number | undefined;
			if (controlArgs.port !== undefined) {
				if (
					typeof controlArgs.port !== "number" ||
					!Number.isInteger(controlArgs.port) ||
					controlArgs.port < 0 ||
					controlArgs.port > 65535
				) {
					throw new HienaError("invalid_arguments", "port must be an integer 0-65535");
				}
				port = controlArgs.port;
			}
			const bridge = this.extensionBridgeFor();
			const result = await bridge.pair(port);
			this.audit("user", "chrome_pair_code_created", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { port: bridge.status().port },
			});
			return { ...result };
		}
		if (action === "chrome_status") {
			await this.refreshEngagement();
			const bridge = this.extensionBridge;
			if (bridge === null) {
				return { running: false, port: null, url: null, pairedClients: 0, pendingPairing: false, sharedTabs: [] };
			}
			return controlJson(bridge.status());
		}
		if (action === "chrome_stop") {
			const engagement = await this.refreshEngagement();
			const bridge = this.extensionBridge;
			this.extensionBridge = null;
			if (bridge !== null) await bridge.close().catch(() => undefined);
			this.audit("user", "chrome_bridge_stopped", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { stopped: bridge !== null },
			});
			return { stopped: bridge !== null };
		}
		if (action === "approval_get") {
			await this.refreshEngagement();
			return { tools: this.engagement().store.getApprovalTools() };
		}
		if (action === "approval_set") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "tools") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
			}
			if (!Array.isArray(controlArgs.tools))
				throw new HienaError("invalid_arguments", "tools must be an array of tool names");
			const tools: string[] = [];
			for (const entry of controlArgs.tools) {
				if (typeof entry !== "string" || (entry !== "*" && !/^[a-z][a-z0-9_]*$/.test(entry))) {
					throw new HienaError("invalid_arguments", `Invalid tool name for approval: ${String(entry)}`);
				}
				if (!tools.includes(entry)) tools.push(entry);
			}
			engagement.store.setApprovalTools(tools);
			this.audit("user", "approval_policy_changed", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { tools },
			});
			return { tools };
		}
		if (action === "credential_add") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			const name = validateCredentialProfileName(requireControlString(controlArgs, "name"));
			const headers = validateCredentialHeaders(controlArgs.headers);
			storeCredentialSecret(
				keychainAccount(engagement.id, name),
				JSON.stringify({ headers }),
				this.options.keychainRunner,
			);
			engagement.store.addCredentialProfile(name);
			this.audit("user", "credential_added", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { name, headerNames: headers.map(([headerName]) => headerName) },
			});
			return { name, headerNames: headers.map(([headerName]) => headerName) };
		}
		if (action === "credential_list") {
			await this.refreshEngagement();
			return { credentials: this.engagement().store.listCredentialProfiles() };
		}
		if (action === "credential_remove") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			const name = validateCredentialProfileName(requireControlString(controlArgs, "name"));
			const secretRemoved = deleteCredentialSecret(
				keychainAccount(engagement.id, name),
				this.options.keychainRunner,
			);
			const profileRemoved = engagement.store.removeCredentialProfile(name);
			this.audit("user", "credential_removed", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { name, removed: secretRemoved || profileRemoved },
			});
			return { removed: secretRemoved || profileRemoved };
		}
		if (action === "payload_add") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "name" && key !== "items") {
					throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
				}
			}
			const name = validatePayloadSetName(requireControlString(controlArgs, "name"));
			const items = validatePayloadItems(controlArgs.items);
			engagement.store.setPayloadSet(name, items);
			this.audit("user", "payload_set_added", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { name, count: items.length },
			});
			return { name, count: items.length };
		}
		if (action === "payload_list") {
			await this.refreshEngagement();
			return controlJson({ payloadSets: this.engagement().store.listPayloadSets() });
		}
		if (action === "payload_remove") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "name") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
			}
			const name = validatePayloadSetName(requireControlString(controlArgs, "name"));
			const removed = engagement.store.removePayloadSet(name);
			this.audit("user", "payload_set_removed", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { name, removed },
			});
			return { removed };
		}
		if (action === "strict_get") {
			await this.refreshEngagement();
			return { enabled: this.engagement().store.getStrictMode() };
		}
		if (action === "strict_set") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "enabled") throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
			}
			if (typeof controlArgs.enabled !== "boolean") {
				throw new HienaError("invalid_arguments", "enabled must be a boolean");
			}
			engagement.store.setStrictMode(controlArgs.enabled);
			this.audit("user", "strict_mode_changed", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: { enabled: controlArgs.enabled },
			});
			return { enabled: controlArgs.enabled };
		}
		if (action === "scope_get") {
			const engagement = await this.refreshEngagement();
			const scope = engagement.currentScope();
			return controlJson({
				engagement: { id: engagement.id, name: engagement.name },
				revision: scope.revision,
				policy: scope.policy,
			});
		}
		if (action === "scope_add_allow") {
			const engagement = await this.refreshEngagement();
			const controlArgs = expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "specs" && key !== "allowPrivate" && key !== "note") {
					throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
				}
			}
			if (!Array.isArray(controlArgs.specs) || controlArgs.specs.some((entry) => typeof entry !== "string")) {
				throw new HienaError("invalid_arguments", "specs must be an array of strings");
			}
			if (controlArgs.allowPrivate !== undefined && typeof controlArgs.allowPrivate !== "boolean") {
				throw new HienaError("invalid_arguments", "allowPrivate must be a boolean");
			}
			if (controlArgs.note !== undefined && typeof controlArgs.note !== "string") {
				throw new HienaError("invalid_arguments", "note must be a string");
			}
			const parsed = parseScopeSpecs(controlArgs.specs as string[]);
			const next = clonePolicy(engagement.currentScope().policy);
			next.rules.push(...parsed.rules);
			if (controlArgs.allowPrivate === true) next.network.allowPrivateAddresses = true;
			const note =
				typeof controlArgs.note === "string" && controlArgs.note.trim() !== ""
					? controlArgs.note.trim().slice(0, 200)
					: "user: scope add";
			const revision = engagement.commitScope(next, note);
			return controlJson({
				revision,
				rulesAdded: parsed.rules.length,
				hasPrivateHost: parsed.hasPrivateHost,
				policy: next,
			});
		}
		if (action === "report_export") {
			const engagement = await this.refreshEngagement();
			const controlArgs = args === undefined ? {} : expectControlRecord(args);
			for (const key of Object.keys(controlArgs)) {
				if (key !== "format" && key !== "raw" && key !== "out" && key !== "findingIds") {
					throw new HienaError("invalid_arguments", `Unknown control argument: ${key}`);
				}
			}
			let format: ReportFormat = "markdown";
			if (controlArgs.format !== undefined) {
				if (controlArgs.format !== "markdown" && controlArgs.format !== "json") {
					throw new HienaError("invalid_arguments", "format must be markdown or json");
				}
				format = controlArgs.format;
			}
			let raw = false;
			if (controlArgs.raw !== undefined) {
				if (typeof controlArgs.raw !== "boolean") {
					throw new HienaError("invalid_arguments", "raw must be a boolean");
				}
				raw = controlArgs.raw;
			}
			let out: string | undefined;
			if (controlArgs.out !== undefined) {
				if (typeof controlArgs.out !== "string") throw new HienaError("invalid_arguments", "out must be a string");
				out = controlArgs.out;
			}
			let findingIds: string[] | undefined;
			if (controlArgs.findingIds !== undefined) {
				if (
					!Array.isArray(controlArgs.findingIds) ||
					controlArgs.findingIds.some((entry) => typeof entry !== "string")
				) {
					throw new HienaError("invalid_arguments", "findingIds must be an array of strings");
				}
				findingIds = controlArgs.findingIds as string[];
			}
			const result = await generateReport(engagement, {
				format,
				raw,
				...(out === undefined ? {} : { out }),
				...(findingIds === undefined ? {} : { findingIds }),
			});
			this.audit("user", "export", {
				decision: "ok",
				scopeRevision: engagement.currentScope().revision,
				detail: {
					file: result.file,
					format: result.format,
					raw: result.raw,
					findings: result.findings,
					evidence: result.evidence,
					flows: result.flows,
				},
			});
			return controlJson(result);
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

function expectControlRecord(args: unknown): Record<string, unknown> {
	if (typeof args !== "object" || args === null || Array.isArray(args)) {
		throw new HienaError("invalid_arguments", "Control arguments must be an object");
	}
	return args as Record<string, unknown>;
}

function requireControlString(args: Record<string, unknown>, key: string): string {
	const value = args[key];
	if (typeof value !== "string") throw new HienaError("invalid_arguments", `${key} must be a string`);
	return value;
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
