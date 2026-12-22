// Browser controller: dedicated Chrome profile over CDP, tabs, snapshots/refs, actions, and network capture.

import { mkdirSync } from "node:fs";
import { HienaError } from "../errors.ts";
import { newId } from "../ids.ts";
import { LIMITS } from "../limits.ts";
import type { ScopeCheck, ScopeDenyReason } from "../scope/check.ts";
import type { ExchangeRequestInput, ExchangeResponseInput } from "../store/flow-recorder.ts";
import type { HeaderPair } from "../store/types.ts";
import { CdpConnection, type CdpEvent } from "./cdp.ts";
import { findChromeExecutable } from "./chrome.ts";

/** A captured browser exchange before the service records it as a flow. */
export interface BrowserCapturedFlow {
	tabId: string;
	startedAt: number;
	durationMs: number;
	request: ExchangeRequestInput;
	response: ExchangeResponseInput | null;
	error: { code: string; message: string } | null;
}

/** Records a captured flow and resolves with its flow id. */
export type CaptureSink = (capture: BrowserCapturedFlow) => Promise<string>;

/** A captured browser WebSocket message before the service stores it. */
export interface BrowserWsMessage {
	direction: "sent" | "received";
	atMs: number;
	opcode: "text" | "binary";
	payload: Buffer;
	size: number;
	truncated: boolean;
}

/** Transport to a paired Chrome extension's shared tabs. */
export interface ExtensionTransport {
	sendCommand(
		shareId: string,
		method: string,
		params: Record<string, unknown>,
		timeoutMs?: number,
	): Promise<Record<string, unknown>>;
	detachTab(shareId: string): void;
}

export interface BrowserControllerOptions {
	profileDir: string;
	executablePath?: string;
	proxyServer?: string;
	headless?: boolean;
	checkNavigation: (rawUrl: string, method: string) => Promise<ScopeCheck>;
	onFlow?: CaptureSink;
	subresourcePolicy?: () => "observe" | "block_outside";
	onSubresourceBlocked?: (url: string, message: string) => void;
	onFlowMessage?: (flowId: string, message: BrowserWsMessage) => Promise<void>;
	extension?: ExtensionTransport;
}

export interface TabInfo {
	tab: string;
	url: string;
	title: string;
}

export interface ConsoleEntry {
	seq: number;
	level: "debug" | "log" | "info" | "warn" | "error";
	text: string;
	url?: string;
	line?: number;
}

export interface WaitForSpec {
	for:
		| { kind: "load" }
		| { kind: "selector"; selector: string; state?: "present" | "visible" | "removed" }
		| { kind: "network_idle"; idleMs?: number }
		| { kind: "user" };
	timeoutMs?: number;
}

export interface WaitResult {
	satisfied: boolean;
	waitedMs: number;
}

export interface TabRequestSpec {
	method: string;
	url: string;
	headers: HeaderPair[];
	body: Buffer | null;
	redirects: "manual" | "follow";
	timeoutMs: number;
}

interface BlockedNavigation {
	seq: number;
	url: string;
	reason: ScopeDenyReason;
	message: string;
	at: number;
}

interface SnapshotState {
	snapshotId: string;
	refs: Set<string>;
	elementsObjectId: string;
}

interface UserAgentOverride {
	userAgent: string;
	platform: string;
	metadata: Record<string, unknown>;
}

interface PendingRequest {
	requestId: string;
	startedAt: number;
	method: string;
	url: string;
	headers: HeaderPair[];
	body: Buffer | null;
	extraRequestHeaders: HeaderPair[] | null;
	responseStatus: number | null;
	responseHeaders: HeaderPair[] | null;
	responseExtraHeaders: HeaderPair[] | null;
	responseMime: string | null;
	responseHttpVersion: string | null;
}

interface PageEventWaiter {
	events: Set<string>;
	resolve: () => void;
}

interface PendingWs {
	requestId: string;
	url: string;
	method: string;
	startedAt: number;
	headers: HeaderPair[];
}

interface TabState {
	tabId: string;
	targetId: string;
	sessionId: string;
	backend: "dedicated" | "extension";
	shareId?: string;
	url: string;
	title: string;
	frameId: string;
	isolatedContextId: number | null;
	consoleCaptureEnabled: boolean;
	snapshot: SnapshotState | null;
	consoleEntries: ConsoleEntry[];
	nextConsoleSeq: number;
	blockedEvents: BlockedNavigation[];
	blockedSeq: number;
	blockedWaiters: Set<() => void>;
	pending: Map<string, PendingRequest>;
	blockedNetworkIds: Set<string>;
	inFlight: Set<string>;
	lastNetworkActivity: number;
	pageEventWaiters: Set<PageEventWaiter>;
	userWaiters: Set<() => void>;
	wsPending: Map<string, PendingWs>;
	wsFlows: Map<string, Promise<string | null>>;
	wsQueuedMessages: Map<string, BrowserWsMessage[]>;
}

interface RecentFlow {
	flowId: string;
	tabId: string;
	method: string;
	url: string;
	startedAt: number;
}

interface FlowWaiter {
	tabId: string;
	method: string;
	url: string;
	minStartedAt: number;
	resolve: (flowId: string | null) => void;
}

const SNAPSHOT_SCRIPT = (view: "actionable" | "text", maxChars: number): string => `(() => {
	const view = ${JSON.stringify(view)};
	const maxChars = ${JSON.stringify(maxChars)};
	const lines = [];
	const elements = [];
	const isVisible = (el) => {
		const r = el.getBoundingClientRect();
		if (r.width <= 0 || r.height <= 0) return false;
		const s = getComputedStyle(el);
		return s.visibility !== "hidden" && s.display !== "none" && s.opacity !== "0";
	};
	if (view === "actionable") {
		const selector = 'a[href],button,input,select,textarea,[role="button"],[role="link"],[role="textbox"],[role="checkbox"],[role="radio"],[role="combobox"],[role="menuitem"],[contenteditable="true"],[tabindex]:not([tabindex="-1"])';
		const els = Array.from(document.querySelectorAll(selector));
		let n = 0;
		for (const el of els) {
			if (!isVisible(el)) continue;
			n += 1;
			const ref = "e" + n;
			elements.push(el);
			let label = "";
			const aria = el.getAttribute("aria-label");
			if (aria) label = aria;
			else if (el.tagName === "INPUT" || el.tagName === "TEXTAREA" || el.tagName === "SELECT") {
				label = el.getAttribute("placeholder") || el.getAttribute("name") || el.getAttribute("title") || "";
			} else {
				label = (el.innerText || el.textContent || "").trim();
			}
			label = String(label).replace(/\\s+/g, " ").slice(0, 120);
			let detail = el.tagName.toLowerCase();
			const type = el.getAttribute("type");
			if (type) detail += "[type=" + type + "]";
			const href = el.getAttribute("href");
			if (href && el.tagName === "A") detail += " href=" + JSON.stringify(href.slice(0, 200));
			if (el.tagName === "SELECT") {
				const options = Array.from(el.options).slice(0, 12).map((o) => String(o.label || o.text || o.value || "").slice(0, 60));
				if (options.length > 0) detail += " options=" + JSON.stringify(options);
			}
			lines.push(ref + " " + detail + " " + JSON.stringify(label));
		}
	}
	const bodyText = ((document.body && document.body.innerText) || "").replace(/\\n{3,}/g, "\\n\\n").trim();
	let text = view === "text" ? bodyText : (lines.length ? lines.join("\\n") + "\\n---\\n" : "") + bodyText;
	let truncated = false;
	if (text.length > maxChars) {
		text = text.slice(0, maxChars);
		truncated = true;
	}
	return {
		payload: { text, truncated, title: document.title || "", url: location.href, refCount: elements.length },
		elements,
	};
})()`;

const KEY_DEFINITIONS: Record<string, { key: string; code: string; keyCode: number; text?: string }> = {
	Enter: { key: "Enter", code: "Enter", keyCode: 13, text: "\r" },
	Escape: { key: "Escape", code: "Escape", keyCode: 27 },
	Tab: { key: "Tab", code: "Tab", keyCode: 9 },
	Backspace: { key: "Backspace", code: "Backspace", keyCode: 8 },
	Delete: { key: "Delete", code: "Delete", keyCode: 46 },
	ArrowUp: { key: "ArrowUp", code: "ArrowUp", keyCode: 38 },
	ArrowDown: { key: "ArrowDown", code: "ArrowDown", keyCode: 40 },
	ArrowLeft: { key: "ArrowLeft", code: "ArrowLeft", keyCode: 37 },
	ArrowRight: { key: "ArrowRight", code: "ArrowRight", keyCode: 39 },
	PageUp: { key: "PageUp", code: "PageUp", keyCode: 33 },
	PageDown: { key: "PageDown", code: "PageDown", keyCode: 34 },
	Home: { key: "Home", code: "Home", keyCode: 36 },
	End: { key: "End", code: "End", keyCode: 35 },
};

/** Owns one launched Chrome process and its tabs. */
export class BrowserController {
	private readonly options: BrowserControllerOptions;
	private cdp: CdpConnection | null = null;
	private userAgentOverride: UserAgentOverride | null = null;
	private dedicatedStarting: Promise<void> | null = null;
	private tabs = new Map<string, TabState>();
	private tabsBySession = new Map<string, TabState>();
	private extensionTabs = new Map<string, TabState>();
	private activeTabId: string | null = null;
	private captureChain: Promise<void> = Promise.resolve();
	private recentFlows: RecentFlow[] = [];
	private flowWaiters = new Set<FlowWaiter>();
	private closed = false;
	private exitReason = "";
	private closeListeners = new Set<(reason: string) => void>();

	private constructor(options: BrowserControllerOptions) {
		this.options = options;
	}

	/** Creates a controller without launching Chrome; dedicated Chrome starts on the first `openTab()`. */
	static attach(options: BrowserControllerOptions): BrowserController {
		return new BrowserController(options);
	}

	/** Launches Chrome with the dedicated profile and connects over the debugging pipe. */
	static async launch(options: BrowserControllerOptions): Promise<BrowserController> {
		const controller = new BrowserController(options);
		await controller.ensureDedicated();
		return controller;
	}

	private async ensureDedicated(): Promise<void> {
		if (this.closed) throw new HienaError("browser_unavailable", this.exitReason || "Browser is closed");
		if (this.cdp !== null && !this.cdp.isClosed) return;
		if (this.dedicatedStarting !== null) return await this.dedicatedStarting;
		const promise = this.startDedicated().finally(() => {
			this.dedicatedStarting = null;
		});
		this.dedicatedStarting = promise;
		await promise;
	}

	private async startDedicated(): Promise<void> {
		mkdirSync(this.options.profileDir, { recursive: true, mode: 0o700 });
		const executable = this.options.executablePath ?? findChromeExecutable();
		const args = [
			`--user-data-dir=${this.options.profileDir}`,
			"--remote-debugging-pipe",
			"--no-first-run",
			"--no-default-browser-check",
			"--disable-blink-features=AutomationControlled",
			"--window-size=1440,900",
			...(this.options.headless === true ? ["--headless=new"] : []),
			...(this.options.proxyServer === undefined
				? []
				: [`--proxy-server=${this.options.proxyServer}`, "--proxy-bypass-list=<-loopback>"]),
			"about:blank",
		];
		const cdp = CdpConnection.spawn(executable, args);
		this.cdp = cdp;
		cdp.onEvent((event) => this.onCdpEvent(event));
		cdp.onExit((reason) => {
			this.markClosed(reason);
		});
		try {
			const version = await cdp.send("Browser.getVersion", {}, undefined, 15000);
			this.userAgentOverride = this.options.headless === true ? buildHeadlessUserAgentOverride(version) : null;
		} catch (error) {
			this.cdp = null;
			await cdp.close();
			throw error instanceof HienaError
				? error
				: new HienaError("browser_unavailable", "Chrome did not respond over CDP");
		}
	}

	private async initializeTab(tab: TabState): Promise<void> {
		await this.send(tab, "Page.enable");
		await this.send(tab, "Network.enable");
		if (tab.backend === "dedicated" && this.userAgentOverride !== null) {
			const override = this.userAgentOverride;
			await this.send(tab, "Network.setUserAgentOverride", {
				userAgent: override.userAgent,
				acceptLanguage: "en-US,en;q=0.9",
				platform: override.platform,
				userAgentMetadata: override.metadata,
			});
		}
		if (tab.backend === "dedicated" && this.options.headless === true) {
			await this.send(tab, "Emulation.setDeviceMetricsOverride", {
				width: 1440,
				height: 813,
				deviceScaleFactor: 2,
				mobile: false,
				screenWidth: 1440,
				screenHeight: 900,
			});
		}
		await this.send(tab, "Log.enable");
		const tree = await this.send(tab, "Page.getFrameTree");
		const frameTree = isRecord(tree.frameTree) ? tree.frameTree : null;
		const frame = frameTree !== null && isRecord(frameTree.frame) ? frameTree.frame : null;
		if (frame !== null && typeof frame.id === "string") tab.frameId = frame.id;
		await this.send(tab, "Fetch.enable", { patterns: [{ urlPattern: "*", requestStage: "Request" }] });
	}

	private send(
		tab: TabState,
		method: string,
		params: Record<string, unknown> = {},
		timeoutMs = 30000,
	): Promise<Record<string, unknown>> {
		if (tab.backend === "extension") {
			if (this.closed) throw new HienaError("browser_unavailable", this.exitReason || "Browser is closed");
			const transport = this.options.extension;
			if (transport === undefined || tab.shareId === undefined) {
				throw new HienaError("browser_unavailable", "Chrome extension bridge is not available");
			}
			return transport.sendCommand(tab.shareId, method, params, timeoutMs);
		}
		const cdp = this.requireCdp();
		return cdp.send(method, params, tab.sessionId, timeoutMs);
	}

	/** Registers a tab explicitly shared by a paired Chrome extension. */
	async registerSharedTab(info: { shareId: string; url: string; title: string }): Promise<void> {
		if (this.closed) throw new HienaError("browser_unavailable", "Browser controller is closed");
		if (this.extensionTabs.has(info.shareId)) return;
		const sessionId = `ext:${info.shareId}`;
		const tab: TabState = {
			tabId: newId("tab"),
			targetId: "",
			sessionId,
			backend: "extension",
			shareId: info.shareId,
			url: info.url,
			title: info.title,
			frameId: "",
			isolatedContextId: null,
			consoleCaptureEnabled: false,
			snapshot: null,
			consoleEntries: [],
			nextConsoleSeq: 1,
			blockedEvents: [],
			blockedSeq: 0,
			blockedWaiters: new Set(),
			pending: new Map(),
			blockedNetworkIds: new Set(),
			inFlight: new Set(),
			lastNetworkActivity: Date.now(),
			pageEventWaiters: new Set(),
			userWaiters: new Set(),
			wsPending: new Map(),
			wsFlows: new Map(),
			wsQueuedMessages: new Map(),
		};
		this.tabs.set(tab.tabId, tab);
		this.tabsBySession.set(sessionId, tab);
		this.extensionTabs.set(info.shareId, tab);
		this.activeTabId = tab.tabId;
		try {
			await this.initializeTab(tab);
		} catch (error) {
			this.removeTab(tab.tabId);
			throw error;
		}
	}

	/** Updates stored URL/title for a shared tab. */
	updateSharedTab(info: { shareId: string; url: string; title: string }): void {
		const tab = this.extensionTabs.get(info.shareId);
		if (tab === undefined) return;
		tab.url = info.url;
		tab.title = info.title;
	}

	/** Removes a shared tab after the user/extension detaches it. */
	detachSharedTab(shareId: string): void {
		const tab = this.extensionTabs.get(shareId);
		if (tab !== undefined) this.removeTab(tab.tabId);
	}

	/** Routes a CDP event emitted by a shared tab's extension debugger. */
	handleExtensionEvent(shareId: string, method: string, params: Record<string, unknown>): void {
		const tab = this.extensionTabs.get(shareId);
		if (tab === undefined || this.closed) return;
		this.onTabEvent(tab, { method, params, sessionId: tab.sessionId });
	}

	get isClosed(): boolean {
		return this.closed;
	}

	/** Registers a close listener; returns an unsubscribe function. */
	onClose(listener: (reason: string) => void): () => void {
		if (this.closed) {
			listener(this.exitReason);
			return () => {};
		}
		this.closeListeners.add(listener);
		return () => this.closeListeners.delete(listener);
	}

	/** Number of currently open tabs. */
	tabCount(): number {
		return this.tabs.size;
	}

	/** Opens a new tab at about:blank (or the given URL after the caller scoped it). */
	async openTab(): Promise<TabInfo> {
		await this.ensureDedicated();
		const cdp = this.requireCdp();
		const created = await cdp.send("Target.createTarget", { url: "about:blank" });
		const targetId = expectString(created, "targetId");
		const attached = await cdp.send("Target.attachToTarget", { targetId, flatten: true });
		const sessionId = expectString(attached, "sessionId");
		const tab: TabState = {
			tabId: newId("tab"),
			targetId,
			sessionId,
			backend: "dedicated",
			url: "about:blank",
			title: "",
			frameId: "",
			isolatedContextId: null,
			consoleCaptureEnabled: false,
			snapshot: null,
			consoleEntries: [],
			nextConsoleSeq: 1,
			blockedEvents: [],
			blockedSeq: 0,
			blockedWaiters: new Set(),
			pending: new Map(),
			blockedNetworkIds: new Set(),
			inFlight: new Set(),
			lastNetworkActivity: Date.now(),
			pageEventWaiters: new Set(),
			userWaiters: new Set(),
			wsPending: new Map(),
			wsFlows: new Map(),
			wsQueuedMessages: new Map(),
		};
		this.tabs.set(tab.tabId, tab);
		this.tabsBySession.set(sessionId, tab);
		this.activeTabId = tab.tabId;
		try {
			await this.initializeTab(tab);
		} catch (error) {
			this.removeTab(tab.tabId);
			throw error;
		}
		return { tab: tab.tabId, url: tab.url, title: tab.title };
	}

	/** Lists open tabs with current URL and title where available. */
	async listTabs(): Promise<Array<TabInfo & { active: boolean }>> {
		const result: Array<TabInfo & { active: boolean }> = [];
		for (const tab of this.tabs.values()) {
			const info = await this.readPageInfo(tab);
			result.push({ tab: tab.tabId, url: info.url, title: info.title, active: tab.tabId === this.activeTabId });
		}
		return result;
	}

	/** Returns the tab state or throws tab_not_found; omitted tab means the active tab. */
	private requireTab(tabId?: string): TabState {
		const resolvedId = tabId ?? this.activeTabId;
		const tab = resolvedId === null || resolvedId === undefined ? undefined : this.tabs.get(resolvedId);
		if (tab === undefined) {
			throw new HienaError(
				"tab_not_found",
				tabId === undefined
					? "No active tab; call browser_open or browser_navigate first"
					: `Browser tab not found: ${tabId}`,
			);
		}
		this.activeTabId = tab.tabId;
		return tab;
	}

	/** Navigates a tab; redirects are checked by the Fetch navigation guard. */
	async navigate(
		tabId: string | undefined,
		rawUrl: string,
		wait: "load" | "domcontentloaded" | "none",
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<TabInfo> {
		const tab = this.requireTab(tabId);
		await this.runPageAction(tab, () => this.send(tab, "Page.navigate", { url: rawUrl }), wait, timeoutMs, signal);
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url, title: info.title };
	}

	private async runPageAction(
		tab: TabState,
		action: () => Promise<Record<string, unknown>>,
		wait: "load" | "domcontentloaded" | "none",
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<Record<string, unknown>> {
		const beforeBlocked = tab.blockedSeq;
		const eventWaiter =
			wait === "none" ? null : this.addPageEventWaiter(tab, wait === "load" ? "load" : "domcontentloaded");
		const blockedPromise = this.waitForBlockedAfter(tab, beforeBlocked, timeoutMs, signal);
		try {
			const response = await action();
			const errorText = typeof response.errorText === "string" ? response.errorText : null;
			if (errorText !== null && errorText !== "") {
				const blocked = await this.waitForBlockedAfter(tab, beforeBlocked, 250, signal);
				if (blocked !== null) throw scopeDeniedFromNavGuard(blocked);
				throw new HienaError("internal", `Navigation failed: ${errorText}`);
			}
			if (wait !== "none" && eventWaiter !== null) {
				const outcome = await Promise.race([
					this.waitForPageEvent(tab, eventWaiter, timeoutMs, signal).then(() => null),
					blockedPromise,
				]);
				if (outcome !== null) throw scopeDeniedFromNavGuard(outcome);
			}
			const blockedNow = await Promise.race([blockedPromise, delay(10, signal).then(() => null)]);
			if (blockedNow !== null) throw scopeDeniedFromNavGuard(blockedNow);
			return response;
		} finally {
			if (eventWaiter !== null) tab.pageEventWaiters.delete(eventWaiter);
		}
	}

	/** Moves back/forward in tab history or reloads; document requests stay scope-checked. */
	async history(
		tabId: string | undefined,
		action: "back" | "forward" | "reload",
		wait: "load" | "domcontentloaded" | "none",
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<TabInfo & { moved: boolean }> {
		const tab = this.requireTab(tabId);
		if (action === "back" || action === "forward") {
			const history = await this.send(tab, "Page.getNavigationHistory");
			const entries = Array.isArray(history.entries) ? history.entries : [];
			const currentIndex = numberOrNull(history.currentIndex) ?? 0;
			const targetIndex = action === "back" ? currentIndex - 1 : currentIndex + 1;
			if (targetIndex < 0 || targetIndex >= entries.length) {
				const info = await this.readPageInfo(tab);
				return { tab: tab.tabId, url: info.url, title: info.title, moved: false };
			}
			const target = isRecord(entries[targetIndex]) ? entries[targetIndex] : null;
			const entryId = target !== null ? numberOrNull(target.id) : null;
			if (entryId === null) throw new HienaError("internal", "Navigation history entry is missing an id");
			await this.runPageAction(
				tab,
				() => this.send(tab, "Page.navigateToHistoryEntry", { entryId }),
				wait,
				timeoutMs,
				signal,
			);
			const info = await this.readPageInfo(tab);
			return { tab: tab.tabId, url: info.url, title: info.title, moved: true };
		}
		await this.runPageAction(tab, () => this.send(tab, "Page.reload", {}), wait, timeoutMs, signal);
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url, title: info.title, moved: true };
	}

	/** Returns current URL/title for a tab (active tab when omitted). */
	async currentInfo(tabId?: string): Promise<TabInfo> {
		const tab = this.requireTab(tabId);
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url, title: info.title };
	}

	/** Snapshot of the page as a bounded text tree with refs (no DOM markers). */
	async snapshot(
		tabId: string | undefined,
		view: "actionable" | "text",
		maxChars: number,
	): Promise<{ snapshotId: string; text: string; truncated: boolean; refCount: number; url: string; title: string }> {
		const tab = this.requireTab(tabId);
		const remote = await this.evaluateRemote(tab, SNAPSHOT_SCRIPT(view, maxChars));
		const elementsObjectId = typeof remote.objectId === "string" ? remote.objectId : null;
		if (elementsObjectId === null) {
			throw new HienaError("internal", "Snapshot script did not return an element handle");
		}
		let payload: Record<string, unknown>;
		try {
			const payloadRemote = await this.callFunctionOn(
				tab,
				elementsObjectId,
				"function(){ return this.payload; }",
				[],
				true,
			);
			if (!isRecord(payloadRemote.value))
				throw new HienaError("internal", "Snapshot script returned unexpected value");
			payload = payloadRemote.value;
		} catch (error) {
			await this.releaseObject(tab, elementsObjectId);
			throw error;
		}
		const text = typeof payload.text === "string" ? payload.text : "";
		const rawCount = numberOrNull(payload.refCount) ?? 0;
		const refCount = Math.max(0, Math.floor(rawCount));
		const refs = new Set<string>();
		for (let index = 1; index <= refCount; index++) refs.add(`e${index}`);
		const snapshotId = newId("snp");
		if (tab.snapshot !== null) await this.releaseObject(tab, tab.snapshot.elementsObjectId);
		tab.snapshot = { snapshotId, refs, elementsObjectId };
		if (typeof payload.url === "string") tab.url = payload.url;
		if (typeof payload.title === "string") tab.title = payload.title;
		return {
			snapshotId,
			text,
			truncated: payload.truncated === true,
			refCount,
			url: tab.url,
			title: tab.title,
		};
	}

	/** Clicks an element from the latest snapshot. */
	async click(
		tabId: string | undefined,
		ref: string,
		options: { signal?: AbortSignal; button?: "left" | "right" | "middle"; clickCount?: number } = {},
	): Promise<{ tab: string; url: string; title: string; navigated: boolean }> {
		const tab = this.requireTab(tabId);
		const before = await this.readPageInfo(tab);
		const beforeSeq = tab.blockedSeq;
		const rect = await this.elementRect(tab, ref);
		const button = options.button ?? "left";
		const clickCount = options.clickCount ?? 1;
		await this.send(tab, "Input.dispatchMouseEvent", { type: "mouseMoved", x: rect.x, y: rect.y });
		for (let count = 1; count <= clickCount; count++) {
			await this.send(tab, "Input.dispatchMouseEvent", {
				type: "mousePressed",
				x: rect.x,
				y: rect.y,
				button,
				clickCount: count,
			});
			await this.send(tab, "Input.dispatchMouseEvent", {
				type: "mouseReleased",
				x: rect.x,
				y: rect.y,
				button,
				clickCount: count,
			});
		}
		const blocked = await this.waitForBlockedAfter(tab, beforeSeq, 100, options.signal);
		if (blocked !== null) throw scopeDeniedFromBlocked(blocked);
		await delay(30, options.signal);
		const after = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: after.url, title: after.title, navigated: after.url !== before.url };
	}

	/** Moves the mouse over an element from the latest snapshot. */
	async hover(
		tabId: string | undefined,
		ref: string,
		signal?: AbortSignal,
	): Promise<{ tab: string; url: string; title: string }> {
		const tab = this.requireTab(tabId);
		const beforeSeq = tab.blockedSeq;
		const rect = await this.elementRect(tab, ref);
		await this.send(tab, "Input.dispatchMouseEvent", { type: "mouseMoved", x: rect.x, y: rect.y });
		const blocked = await this.waitForBlockedAfter(tab, beforeSeq, 100, signal);
		if (blocked !== null) throw scopeDeniedFromBlocked(blocked);
		await delay(30, signal);
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url, title: info.title };
	}

	/** Types text into an input/textarea/contenteditable element from the latest snapshot. */
	async type(
		tabId: string | undefined,
		ref: string,
		text: string,
		mode: "replace" | "append",
	): Promise<{ tab: string; url: string }> {
		const tab = this.requireTab(tabId);
		const objectId = await this.elementObjectId(tab, ref);
		let focused: unknown;
		try {
			const remote = await this.callFunctionOn(
				tab,
				objectId,
				`function(mode) {
					this.focus();
					const isField = this.tagName === "INPUT" || this.tagName === "TEXTAREA";
					if (mode === "replace") {
						if (isField) this.select();
						else if (this.isContentEditable) {
							const range = document.createRange();
							range.selectNodeContents(this);
							const sel = window.getSelection();
							if (sel) { sel.removeAllRanges(); sel.addRange(range); }
						} else if (typeof this.select === "function") this.select();
					} else if (isField) {
						const len = this.value.length;
						this.setSelectionRange(len, len);
					} else if (this.isContentEditable) {
						const range = document.createRange();
						range.selectNodeContents(this);
						range.collapse(false);
						const sel = window.getSelection();
						if (sel) { sel.removeAllRanges(); sel.addRange(range); }
					}
					return true;
				}`,
				[{ value: mode }],
				true,
			);
			focused = remote.value;
		} finally {
			await this.releaseObject(tab, objectId);
		}
		if (focused !== true) throw new HienaError("ref_stale", `Element ref is stale: ${ref}`);
		await this.send(tab, "Input.insertText", { text });
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url };
	}

	/** Selects an option in a <select> element from the latest snapshot. */
	async select(
		tabId: string | undefined,
		ref: string,
		selection: { value?: string; label?: string },
	): Promise<{ tab: string; value: string; label: string }> {
		const tab = this.requireTab(tabId);
		const objectId = await this.elementObjectId(tab, ref);
		try {
			const remote = await this.callFunctionOn(
				tab,
				objectId,
				`function(selection) {
					if (this.tagName !== "SELECT") return { ok: false, reason: "not_select" };
					const options = Array.from(this.options || []);
					const index = selection.value !== undefined
						? options.findIndex((option) => option.value === selection.value)
						: options.findIndex((option) => option.label === selection.label || option.text === selection.label);
					if (index < 0) return { ok: false, reason: "option_not_found" };
					this.selectedIndex = index;
					this.dispatchEvent(new Event("input", { bubbles: true }));
					this.dispatchEvent(new Event("change", { bubbles: true }));
					return { ok: true, value: this.value, label: this.options[index].label };
				}`,
				[{ value: selection }],
				true,
			);
			const value = remote.value;
			if (!isRecord(value)) throw new HienaError("internal", "Select script returned unexpected value");
			if (value.ok !== true) {
				if (value.reason === "not_select") {
					throw new HienaError("invalid_arguments", `Element ref is not a select: ${ref}`);
				}
				throw new HienaError("invalid_arguments", `Select option not found on ${ref}`);
			}
			return {
				tab: tab.tabId,
				value: typeof value.value === "string" ? value.value : "",
				label: typeof value.label === "string" ? value.label : "",
			};
		} finally {
			await this.releaseObject(tab, objectId);
		}
	}

	/** Sends a key or key chord to the focused page element. */
	async press(
		tabId: string | undefined,
		keySpec: string,
		signal?: AbortSignal,
	): Promise<{ tab: string; url: string; title: string }> {
		const tab = this.requireTab(tabId);
		const parsed = parseKeySpec(keySpec);
		const beforeSeq = tab.blockedSeq;
		const base = {
			modifiers: parsed.modifiers,
			key: parsed.key,
			code: parsed.code,
			windowsVirtualKeyCode: parsed.keyCode,
			nativeVirtualKeyCode: parsed.keyCode,
			...(parsed.text === undefined ? {} : { text: parsed.text }),
		};
		await this.send(tab, "Input.dispatchKeyEvent", { type: "keyDown", ...base });
		await this.send(tab, "Input.dispatchKeyEvent", {
			type: "keyUp",
			modifiers: parsed.modifiers,
			key: parsed.key,
			code: parsed.code,
			windowsVirtualKeyCode: parsed.keyCode,
		});
		const blocked = await this.waitForBlockedAfter(tab, beforeSeq, 100, signal);
		if (blocked !== null) throw scopeDeniedFromBlocked(blocked);
		const info = await this.readPageInfo(tab);
		return { tab: tab.tabId, url: info.url, title: info.title };
	}

	/** Scrolls the page. */
	async scroll(
		tabId: string | undefined,
		direction: "down" | "up" | "top" | "bottom",
		amount?: number,
	): Promise<{ tab: string }> {
		const tab = this.requireTab(tabId);
		await this.evaluateValue(
			tab,
			`(() => {
				const amount = ${JSON.stringify(amount ?? null)};
				const direction = ${JSON.stringify(direction)};
				if (direction === "top") window.scrollTo(0, 0);
				else if (direction === "bottom") window.scrollTo(0, document.documentElement.scrollHeight);
				else window.scrollBy(0, (direction === "down" ? 1 : -1) * (amount === null ? window.innerHeight : amount));
				return true;
			})()`,
		);
		return { tab: tab.tabId };
	}

	/** Waits for a page condition, returning whether it was satisfied before the timeout. */
	async wait(
		tabId: string | undefined,
		spec: WaitForSpec,
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<WaitResult> {
		const tab = this.requireTab(tabId);
		const startedAt = Date.now();
		if (spec.for.kind === "user") {
			const satisfied = await this.waitForUser(tab, timeoutMs, signal);
			return { satisfied, waitedMs: Date.now() - startedAt };
		}
		const deadline = startedAt + timeoutMs;
		for (;;) {
			throwIfAborted(signal);
			let done = false;
			if (spec.for.kind === "load") {
				const value = await this.evaluateValue(tab, "document.readyState === 'complete'").catch(() => false);
				done = value === true;
			} else if (spec.for.kind === "selector") {
				const state = spec.for.state ?? "present";
				const selector = spec.for.selector;
				const expression = `(() => {
					const el = document.querySelector(${JSON.stringify(selector)});
					if (${JSON.stringify(state)} === "present") return !!el;
					if (${JSON.stringify(state)} === "removed") return !el;
					if (!el) return false;
					const r = el.getBoundingClientRect();
					const s = getComputedStyle(el);
					return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none";
				})()`;
				try {
					const value = await this.evaluateValue(tab, expression);
					done = value === true;
				} catch (error) {
					if (error instanceof HienaError && error.message.includes("Invalid")) throw error;
					done = false;
				}
			} else if (spec.for.kind === "network_idle") {
				const idleMs = spec.for.idleMs ?? 500;
				done = tab.inFlight.size === 0 && Date.now() - tab.lastNetworkActivity >= idleMs;
			}
			if (done) return { satisfied: true, waitedMs: Date.now() - startedAt };
			if (Date.now() >= deadline) return { satisfied: false, waitedMs: Date.now() - startedAt };
			await delay(Math.min(50, Math.max(1, deadline - Date.now())), signal);
		}
	}

	private async waitForUser(tab: TabState, timeoutMs: number, signal?: AbortSignal): Promise<boolean> {
		return await new Promise<boolean>((resolve) => {
			let settled = false;
			const finish = (value: boolean) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				tab.userWaiters.delete(onResume);
				signal?.removeEventListener("abort", onAbort);
				resolve(value);
			};
			const onResume = () => finish(true);
			const onAbort = () => finish(false);
			const timer = setTimeout(() => finish(false), timeoutMs);
			tab.userWaiters.add(onResume);
			if (signal !== undefined) {
				if (signal.aborted) {
					finish(false);
					return;
				}
				signal.addEventListener("abort", onAbort, { once: true });
			}
		});
	}

	/** Releases every parked `browser_wait` with `for.kind: "user"`. */
	resumeUserWait(): number {
		let resumed = 0;
		for (const tab of this.tabs.values()) {
			for (const waiter of [...tab.userWaiters]) {
				waiter();
				resumed++;
			}
		}
		return resumed;
	}

	/** Captures a PNG screenshot of the viewport or full page. */
	async screenshot(
		tabId: string | undefined,
		scope: "viewport" | "page",
	): Promise<{ png: Buffer; width: number; height: number }> {
		const tab = this.requireTab(tabId);
		const result = await this.send(
			tab,
			"Page.captureScreenshot",
			{ format: "png", fromSurface: true, captureBeyondViewport: scope === "page" },
			60000,
		);
		const data = expectString(result, "data");
		const metrics = await this.send(tab, "Page.getLayoutMetrics", {}).catch(() => ({}) as Record<string, unknown>);
		const contentSize = isRecord(metrics.cssContentSize)
			? metrics.cssContentSize
			: isRecord(metrics.contentSize)
				? metrics.contentSize
				: null;
		const viewport = isRecord(metrics.cssVisualViewport)
			? metrics.cssVisualViewport
			: isRecord(metrics.visualViewport)
				? metrics.visualViewport
				: isRecord(metrics.layoutViewport)
					? metrics.layoutViewport
					: null;
		const chosen = scope === "page" ? contentSize : viewport;
		const rawWidth = chosen === null ? undefined : (chosen.width ?? chosen.clientWidth);
		const rawHeight = chosen === null ? undefined : (chosen.height ?? chosen.clientHeight);
		return {
			png: Buffer.from(data, "base64"),
			width: isFiniteNumber(rawWidth) ? Math.round(rawWidth) : 0,
			height: isFiniteNumber(rawHeight) ? Math.round(rawHeight) : 0,
		};
	}

	/**
	 * Returns buffered console/log entries after a sequence number. Console API capture is enabled lazily
	 * because CDP Runtime.enable is observable by hostile pages; browser Log entries are always collected.
	 */
	async console(
		tabId: string | undefined,
		afterSeq: number,
		limit: number,
	): Promise<{
		entries: ConsoleEntry[];
		nextSeq: number;
		truncated: boolean;
		captureEnabled: true;
		enabledNow: boolean;
		note?: string;
	}> {
		const tab = this.requireTab(tabId);
		let enabledNow = false;
		if (!tab.consoleCaptureEnabled) {
			await this.send(tab, "Runtime.enable");
			tab.consoleCaptureEnabled = true;
			enabledNow = true;
		}
		const filtered = tab.consoleEntries.filter((entry) => entry.seq > afterSeq);
		const entries = filtered.slice(0, limit).map((entry) => ({ ...entry }));
		const truncated = filtered.length > limit;
		const last = tab.consoleEntries.at(-1);
		return {
			entries,
			nextSeq: last?.seq ?? afterSeq,
			truncated,
			captureEnabled: true,
			enabledNow,
			...(enabledNow
				? { note: "Console capture enabled from now on; reload or interact with the page to collect entries." }
				: {}),
		};
	}

	/** Closes one tab (for a shared extension tab this detaches the debugger instead of closing the user's tab). */
	async closeTab(tabId: string | undefined): Promise<{ closed: true }> {
		const tab = this.requireTab(tabId);
		if (tab.backend === "extension") {
			if (tab.shareId !== undefined) {
				this.extensionTabs.delete(tab.shareId);
				this.options.extension?.detachTab(tab.shareId);
			}
			this.removeTab(tab.tabId);
			return { closed: true };
		}
		await this.ensureDedicated();
		const cdp = this.requireCdp();
		await cdp.send("Target.closeTarget", { targetId: tab.targetId }).catch(() => undefined);
		this.removeTab(tab.tabId);
		return { closed: true };
	}

	/** Sends a request from a tab's page context with the browser's live credentials. */
	async sendInTab(tabId: string, request: TabRequestSpec): Promise<{ flowId: string }> {
		const tab = this.requireTab(tabId);
		const startedAt = Date.now();
		const minStartedAt = startedAt - 100;
		const pageRequest = {
			method: request.method,
			url: request.url,
			headers: request.headers,
			bodyBase64: request.body === null ? null : request.body.toString("base64"),
			redirect: request.redirects === "follow" ? "follow" : "manual",
		};
		const expression = `(async () => {
			const args = ${JSON.stringify(pageRequest)};
			try {
				const init = { method: args.method, headers: args.headers, credentials: "include", redirect: args.redirect };
				if (args.bodyBase64 !== null && args.method !== "GET" && args.method !== "HEAD") {
					const binary = atob(args.bodyBase64);
					const bytes = new Uint8Array(binary.length);
					for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
					init.body = bytes;
				}
				const res = await fetch(args.url, init);
				await res.arrayBuffer();
				return { ok: true, status: res.status };
			} catch (error) {
				return { ok: false, error: String(error) };
			}
		})()`;
		const remote = await this.evaluatePage(tab, expression, {
			awaitPromise: true,
			byValue: true,
			timeoutMs: request.timeoutMs,
		});
		const value = remote.value;
		if (!isRecord(value)) throw new HienaError("internal", "Browser fetch returned an unexpected result");
		if (value.ok !== true) {
			const errorText = typeof value.error === "string" ? value.error : "browser fetch failed";
			const lateFlow = await this.waitForCapturedFlow(tab.tabId, request.method, request.url, minStartedAt, 200);
			if (lateFlow !== null) return { flowId: lateFlow };
			throw new HienaError("internal", `Browser fetch failed: ${errorText}`);
		}
		const flowId = await this.waitForCapturedFlow(
			tab.tabId,
			request.method,
			request.url,
			minStartedAt,
			Math.min(request.timeoutMs, 10000),
		);
		if (flowId === null) throw new HienaError("internal", "Browser fetch completed but no flow was captured");
		return { flowId };
	}

	/** Resolves with the flow id of a captured flow matching the request, or null on timeout. */
	private waitForCapturedFlow(
		tabId: string,
		method: string,
		url: string,
		minStartedAt: number,
		timeoutMs: number,
	): Promise<string | null> {
		let normalizedUrl = url;
		try {
			normalizedUrl = new URL(url).toString();
		} catch {
			// keep raw
		}
		for (let index = this.recentFlows.length - 1; index >= 0; index--) {
			const flow = this.recentFlows[index];
			if (flow === undefined) continue;
			if (
				flow.tabId === tabId &&
				flow.method.toUpperCase() === method.toUpperCase() &&
				flow.url === normalizedUrl &&
				flow.startedAt >= minStartedAt
			) {
				return Promise.resolve(flow.flowId);
			}
		}
		return new Promise<string | null>((resolve) => {
			const waiter: FlowWaiter = {
				tabId,
				method: method.toUpperCase(),
				url: normalizedUrl,
				minStartedAt,
				resolve: (flowId) => {
					clearTimeout(timer);
					this.flowWaiters.delete(waiter);
					resolve(flowId);
				},
			};
			const timer = setTimeout(() => waiter.resolve(null), timeoutMs);
			this.flowWaiters.add(waiter);
		});
	}

	/** Awaits all queued flow capture writes. */
	async flushCaptures(): Promise<void> {
		await this.captureChain;
	}

	/** Closes Chrome and releases resources. */
	async close(): Promise<void> {
		const cdp = this.cdp;
		this.markClosed("Browser closed");
		if (cdp !== null) await cdp.close();
	}

	private markClosed(reason: string): void {
		if (this.closed) return;
		this.closed = true;
		this.exitReason = reason;
		for (const waiter of this.flowWaiters) waiter.resolve(null);
		this.flowWaiters.clear();
		for (const tab of this.tabs.values()) {
			for (const waiter of tab.userWaiters) waiter();
			tab.userWaiters.clear();
		}
		for (const listener of [...this.closeListeners]) listener(reason);
		this.closeListeners.clear();
		this.tabs.clear();
		this.tabsBySession.clear();
		this.extensionTabs.clear();
	}

	private requireCdp(): CdpConnection {
		if (this.cdp === null || this.closed || this.cdp.isClosed) {
			throw new HienaError(
				"browser_unavailable",
				this.exitReason || this.cdp?.closedReason || "Browser is not running",
			);
		}
		return this.cdp;
	}

	private removeTab(tabId: string): void {
		const tab = this.tabs.get(tabId);
		if (tab === undefined) return;
		if (tab.snapshot !== null) void this.releaseObject(tab, tab.snapshot.elementsObjectId);
		this.tabs.delete(tabId);
		this.tabsBySession.delete(tab.sessionId);
		if (tab.shareId !== undefined) this.extensionTabs.delete(tab.shareId);
		if (this.activeTabId === tabId) this.activeTabId = [...this.tabs.keys()].at(-1) ?? null;
		for (const waiter of tab.userWaiters) waiter();
		tab.userWaiters.clear();
	}

	private requireRef(tab: TabState, ref: string): number {
		const match = /^e(\d+)$/.exec(ref);
		if (tab.snapshot === null || !tab.snapshot.refs.has(ref) || match === null) {
			throw new HienaError("ref_stale", `Element ref is stale or unknown: ${ref}; take a new snapshot`);
		}
		return Number(match[1]) - 1;
	}

	private async releaseObject(tab: TabState, objectId: string): Promise<void> {
		await this.send(tab, "Runtime.releaseObject", { objectId }).catch(() => undefined);
	}

	private async refreshFrameTree(tab: TabState): Promise<void> {
		const tree = await this.send(tab, "Page.getFrameTree");
		const frameTree = isRecord(tree.frameTree) ? tree.frameTree : null;
		const frame = frameTree !== null && isRecord(frameTree.frame) ? frameTree.frame : null;
		if (frame !== null && typeof frame.id === "string") tab.frameId = frame.id;
	}

	private async ensureIsolatedContext(tab: TabState): Promise<number> {
		if (tab.isolatedContextId !== null) return tab.isolatedContextId;
		if (tab.frameId === "") await this.refreshFrameTree(tab);
		if (tab.frameId === "") throw new HienaError("internal", "Page frame is not available");
		const created = await this.send(tab, "Page.createIsolatedWorld", { frameId: tab.frameId });
		const contextId = numberOrNull(created.executionContextId);
		if (contextId === null) throw new HienaError("internal", "Page isolated world was not created");
		tab.isolatedContextId = contextId;
		return contextId;
	}

	private async evaluatePage(
		tab: TabState,
		expression: string,
		options: { awaitPromise?: boolean; byValue?: boolean; timeoutMs?: number } = {},
	): Promise<Record<string, unknown>> {
		const byValue = options.byValue !== false;
		for (let attempt = 0; attempt < 2; attempt++) {
			const contextId = await this.ensureIsolatedContext(tab);
			try {
				const result = await this.send(
					tab,
					"Runtime.evaluate",
					{
						expression,
						awaitPromise: options.awaitPromise === true,
						returnByValue: byValue,
						contextId,
					},
					options.timeoutMs ?? 30000,
				);
				throwIfPageException(result);
				const remote = result.result;
				return isRecord(remote) ? remote : {};
			} catch (error) {
				if (attempt === 0 && isStaleContextError(error)) {
					tab.isolatedContextId = null;
					tab.frameId = "";
					continue;
				}
				throw error;
			}
		}
		throw new HienaError("internal", "Page evaluation failed");
	}

	private async evaluateRemote(tab: TabState, expression: string): Promise<Record<string, unknown>> {
		return await this.evaluatePage(tab, expression, { byValue: false });
	}

	private async evaluateValue(tab: TabState, expression: string): Promise<unknown> {
		const remote = await this.evaluatePage(tab, expression, { byValue: true });
		if ("value" in remote) return remote.value;
		return undefined;
	}

	private async callFunctionOn(
		tab: TabState,
		objectId: string,
		functionDeclaration: string,
		args: Array<{ value: unknown } | { objectId: string }>,
		byValue: boolean,
	): Promise<Record<string, unknown>> {
		try {
			const result = await this.send(tab, "Runtime.callFunctionOn", {
				objectId,
				functionDeclaration,
				arguments: args,
				returnByValue: byValue,
			});
			throwIfPageException(result);
			const remote = result.result;
			return isRecord(remote) ? remote : {};
		} catch (error) {
			if (error instanceof HienaError && isStaleContextError(error)) {
				throw new HienaError("ref_stale", "Element ref is stale; take a new snapshot");
			}
			throw error;
		}
	}

	private async elementObjectId(tab: TabState, ref: string): Promise<string> {
		const index = this.requireRef(tab, ref);
		const snapshot = tab.snapshot;
		if (snapshot === null) throw new HienaError("ref_stale", `Element ref is stale or unknown: ${ref}`);
		const remote = await this.callFunctionOn(
			tab,
			snapshot.elementsObjectId,
			"function(index){ return this.elements[index] || null; }",
			[{ value: index }],
			false,
		);
		const objectId = typeof remote.objectId === "string" ? remote.objectId : null;
		if (objectId === null) throw new HienaError("ref_stale", `Element ref is stale or unknown: ${ref}`);
		return objectId;
	}

	private async elementRect(tab: TabState, ref: string): Promise<{ x: number; y: number }> {
		const objectId = await this.elementObjectId(tab, ref);
		try {
			const remote = await this.callFunctionOn(
				tab,
				objectId,
				`function(){
					this.scrollIntoView({ block: "center", inline: "center" });
					const r = this.getBoundingClientRect();
					return { x: r.left + r.width / 2, y: r.top + r.height / 2, visible: r.width > 0 && r.height > 0 };
				}`,
				[],
				true,
			);
			const rect = remote.value;
			if (!isRecord(rect) || !isFiniteNumber(rect.x) || !isFiniteNumber(rect.y) || rect.visible !== true) {
				throw new HienaError("ref_stale", `Element ref is stale or not visible: ${ref}`);
			}
			return { x: rect.x, y: rect.y };
		} finally {
			await this.releaseObject(tab, objectId);
		}
	}

	private async readPageInfo(tab: TabState): Promise<{ url: string; title: string }> {
		try {
			const value = await this.evaluateValue(tab, "({ url: location.href, title: document.title })");
			if (isRecord(value)) {
				const url = typeof value.url === "string" ? value.url : tab.url;
				const title = typeof value.title === "string" ? value.title : tab.title;
				tab.url = url;
				tab.title = title;
				return { url, title };
			}
		} catch {
			// A tab mid-navigation or closed can reject evaluation; fall back to the last known values.
		}
		return { url: tab.url, title: tab.title };
	}

	private addPageEventWaiter(tab: TabState, event: string): PageEventWaiter {
		const waiter: PageEventWaiter = { events: new Set([event]), resolve: () => {} };
		tab.pageEventWaiters.add(waiter);
		return waiter;
	}

	private async waitForPageEvent(
		tab: TabState,
		waiter: PageEventWaiter,
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<void> {
		return await new Promise<void>((resolve, reject) => {
			let settled = false;
			waiter.resolve = () => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				signal?.removeEventListener("abort", onAbort);
				tab.pageEventWaiters.delete(waiter);
				resolve();
			};
			const onAbort = () => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				tab.pageEventWaiters.delete(waiter);
				reject(abortError());
			};
			const timer = setTimeout(() => {
				if (settled) return;
				settled = true;
				signal?.removeEventListener("abort", onAbort);
				tab.pageEventWaiters.delete(waiter);
				resolve();
			}, timeoutMs);
			if (signal !== undefined) {
				if (signal.aborted) {
					onAbort();
					return;
				}
				signal.addEventListener("abort", onAbort, { once: true });
			}
		});
	}

	private waitForBlockedAfter(
		tab: TabState,
		afterSeq: number,
		timeoutMs: number,
		signal?: AbortSignal,
	): Promise<BlockedNavigation | null> {
		const existing = tab.blockedEvents.find((event) => event.seq > afterSeq);
		if (existing !== undefined) return Promise.resolve(existing);
		return new Promise<BlockedNavigation | null>((resolve) => {
			let settled = false;
			const finish = (event: BlockedNavigation | null) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				tab.blockedWaiters.delete(check);
				signal?.removeEventListener("abort", onAbort);
				resolve(event);
			};
			const check = () => {
				const found = tab.blockedEvents.find((event) => event.seq > afterSeq);
				if (found !== undefined) finish(found);
			};
			const onAbort = () => finish(null);
			const timer = setTimeout(() => finish(null), timeoutMs);
			tab.blockedWaiters.add(check);
			if (signal !== undefined) {
				if (signal.aborted) {
					finish(null);
					return;
				}
				signal.addEventListener("abort", onAbort, { once: true });
			}
			check();
		});
	}

	private recordBlocked(tab: TabState, url: string, reason: ScopeDenyReason, message: string): void {
		tab.blockedSeq += 1;
		tab.blockedEvents.push({ seq: tab.blockedSeq, url, reason, message, at: Date.now() });
		if (tab.blockedEvents.length > 50) tab.blockedEvents.shift();
		for (const waiter of [...tab.blockedWaiters]) waiter();
	}

	private onCdpEvent(event: CdpEvent): void {
		if (event.sessionId !== undefined) {
			const tab = this.tabsBySession.get(event.sessionId);
			if (tab !== undefined) this.onTabEvent(tab, event);
			return;
		}
		if (event.method === "Target.targetDestroyed") {
			const targetId = event.params.targetId;
			if (typeof targetId === "string") {
				for (const tab of this.tabs.values()) {
					if (tab.targetId === targetId) this.removeTab(tab.tabId);
				}
			}
		}
	}

	private onTabEvent(tab: TabState, event: CdpEvent): void {
		const params = event.params;
		switch (event.method) {
			case "Network.requestWillBeSent":
				this.onRequestWillBeSent(tab, params);
				break;
			case "Network.requestWillBeSentExtraInfo":
				this.onRequestExtraInfo(tab, params);
				break;
			case "Network.responseReceived":
				this.onResponseReceived(tab, params);
				break;
			case "Network.responseReceivedExtraInfo":
				this.onResponseExtraInfo(tab, params);
				break;
			case "Network.loadingFinished":
				this.onLoadingFinished(tab, params);
				break;
			case "Network.loadingFailed":
				this.onLoadingFailed(tab, params);
				break;
			case "Network.webSocketCreated":
				this.onWebSocketCreated(tab, params);
				break;
			case "Network.webSocketWillSendHandshakeRequest":
				this.onWebSocketHandshakeRequest(tab, params);
				break;
			case "Network.webSocketHandshakeResponseReceived":
				this.onWebSocketHandshakeResponse(tab, params);
				break;
			case "Network.webSocketFrameSent":
				this.onWebSocketFrame(tab, params, "sent");
				break;
			case "Network.webSocketFrameReceived":
				this.onWebSocketFrame(tab, params, "received");
				break;
			case "Network.webSocketClosed":
				tab.wsPending.delete(typeof params.requestId === "string" ? params.requestId : "");
				break;
			case "Page.frameNavigated":
				this.onFrameNavigated(tab, params);
				break;
			case "Page.loadEventFired":
				this.firePageEvent(tab, "load");
				break;
			case "Page.domContentEventFired":
				this.firePageEvent(tab, "domcontentloaded");
				break;
			case "Runtime.consoleAPICalled":
				this.onConsoleApi(tab, params);
				break;
			case "Runtime.exceptionThrown":
				this.onExceptionThrown(tab, params);
				break;
			case "Log.entryAdded":
				this.onLogEntry(tab, params);
				break;
			case "Fetch.requestPaused":
				void this.onFetchPaused(tab, params);
				break;
			default:
				break;
		}
	}

	private onRequestWillBeSent(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const request = isRecord(params.request) ? params.request : null;
		if (requestId === null || request === null) return;
		const redirectResponse = isRecord(params.redirectResponse) ? params.redirectResponse : null;
		if (redirectResponse !== null) {
			const previous = tab.pending.get(requestId);
			if (previous !== undefined) {
				tab.pending.delete(requestId);
				this.finalizePending(
					tab,
					previous,
					{
						status: numberOrNull(redirectResponse.status) ?? 0,
						headers: headerPairsFromObject(redirectResponse.headers),
						mime: typeof redirectResponse.mimeType === "string" ? redirectResponse.mimeType : null,
						bodyUnavailable: true,
					},
					null,
				);
			}
		}
		const url = typeof request.url === "string" ? request.url : "";
		const method = typeof request.method === "string" ? request.method.toUpperCase() : "GET";
		if (!isHttpUrl(url)) return;
		const postData = typeof request.postData === "string" ? Buffer.from(request.postData, "utf8") : null;
		tab.pending.set(requestId, {
			requestId,
			startedAt: Date.now(),
			method,
			url,
			headers: headerPairsFromObject(request.headers),
			body: postData,
			extraRequestHeaders: null,
			responseStatus: null,
			responseHeaders: null,
			responseExtraHeaders: null,
			responseMime: null,
			responseHttpVersion: null,
		});
		tab.inFlight.add(requestId);
		tab.lastNetworkActivity = Date.now();
	}

	private onRequestExtraInfo(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		if (requestId === null) return;
		const pending = tab.pending.get(requestId);
		if (pending === undefined) return;
		pending.extraRequestHeaders = headerPairsFromObject(params.headers);
	}

	private onResponseReceived(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const response = isRecord(params.response) ? params.response : null;
		if (requestId === null || response === null) return;
		const pending = tab.pending.get(requestId);
		if (pending === undefined) return;
		if (tab.blockedNetworkIds.has(requestId)) {
			tab.pending.delete(requestId);
			return;
		}
		pending.responseStatus = numberOrNull(response.status);
		pending.responseHeaders = headerPairsFromObject(response.headers);
		pending.responseMime = typeof response.mimeType === "string" ? response.mimeType : null;
		pending.responseHttpVersion = typeof response.protocol === "string" ? response.protocol.toUpperCase() : null;
		tab.lastNetworkActivity = Date.now();
	}

	private onResponseExtraInfo(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		if (requestId === null) return;
		const pending = tab.pending.get(requestId);
		if (pending === undefined) return;
		pending.responseExtraHeaders = headerPairsFromObject(params.headers);
		if (pending.responseStatus === null) pending.responseStatus = numberOrNull(params.statusCode);
	}

	private onLoadingFinished(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		if (requestId === null) return;
		tab.inFlight.delete(requestId);
		tab.lastNetworkActivity = Date.now();
		const pending = tab.pending.get(requestId);
		if (pending === undefined) return;
		tab.pending.delete(requestId);
		if (tab.blockedNetworkIds.has(requestId)) {
			tab.blockedNetworkIds.delete(requestId);
			return;
		}
		if (pending.responseStatus === null) return;
		const responseForRecord = {
			status: pending.responseStatus,
			httpVersion: pending.responseHttpVersion,
			mime: pending.responseMime,
			headers: mergeHeaders(pending.responseHeaders ?? [], pending.responseExtraHeaders ?? []),
			bodyUnavailable: false,
		};
		const cdp = this.cdp;
		if (cdp === null) return;
		void cdp
			.send("Network.getResponseBody", { requestId }, tab.sessionId, 15000)
			.then((bodyResult) => {
				const bodyText = typeof bodyResult.body === "string" ? bodyResult.body : null;
				const base64 = bodyResult.base64Encoded === true;
				const body =
					bodyText === null ? null : base64 ? Buffer.from(bodyText, "base64") : Buffer.from(bodyText, "utf8");
				this.finalizePending(
					tab,
					pending,
					{
						...responseForRecord,
						...(body === null ? { bodyUnavailable: true } : { body, bodySize: body.length }),
					},
					null,
				);
			})
			.catch(() => {
				this.finalizePending(tab, pending, { ...responseForRecord, bodyUnavailable: true }, null);
			});
	}

	private onLoadingFailed(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		if (requestId === null) return;
		tab.inFlight.delete(requestId);
		tab.lastNetworkActivity = Date.now();
		const pending = tab.pending.get(requestId);
		tab.pending.delete(requestId);
		if (pending === undefined) return;
		if (tab.blockedNetworkIds.has(requestId)) {
			tab.blockedNetworkIds.delete(requestId);
			return;
		}
		const errorText = typeof params.errorText === "string" ? params.errorText : "network error";
		const errorCode = mapCdpNetworkError(errorText);
		this.finalizePending(tab, pending, null, { code: errorCode, message: errorText });
	}

	private onWebSocketCreated(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const rawUrl = typeof params.url === "string" ? params.url : null;
		if (requestId === null || rawUrl === null) return;
		const url = httpEquivalentWebSocketUrl(rawUrl);
		if (url === null) return;
		tab.wsPending.set(requestId, {
			requestId,
			url,
			method: "GET",
			startedAt: Date.now(),
			headers: [],
		});
		tab.lastNetworkActivity = Date.now();
	}

	private onWebSocketHandshakeRequest(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const request = isRecord(params.request) ? params.request : null;
		if (requestId === null || request === null) return;
		const existing = tab.wsPending.get(requestId);
		const rawUrl = typeof request.url === "string" ? request.url : null;
		const url = rawUrl === null ? existing?.url : (httpEquivalentWebSocketUrl(rawUrl) ?? existing?.url);
		if (url === undefined) return;
		tab.wsPending.set(requestId, {
			requestId,
			url,
			method: typeof request.method === "string" ? request.method.toUpperCase() : "GET",
			startedAt: existing?.startedAt ?? Date.now(),
			headers: headerPairsFromObject(request.headers),
		});
	}

	private onWebSocketHandshakeResponse(tab: TabState, params: Record<string, unknown>): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const response = isRecord(params.response) ? params.response : null;
		if (requestId === null || response === null) return;
		const ws = tab.wsPending.get(requestId);
		tab.wsPending.delete(requestId);
		if (ws === undefined) return;
		const responseHeaders = headerPairsFromObject(response.headers);
		const status = numberOrNull(response.status) ?? 101;
		const pending: PendingRequest = {
			requestId,
			startedAt: ws.startedAt,
			method: ws.method,
			url: ws.url,
			headers: ws.headers,
			body: null,
			extraRequestHeaders: null,
			responseStatus: status,
			responseHeaders,
			responseExtraHeaders: null,
			responseMime: null,
			responseHttpVersion: null,
		};
		const flowPromise = this.finalizePending(
			tab,
			pending,
			{ status, httpVersion: null, mime: null, headers: responseHeaders, bodyUnavailable: false },
			null,
		);
		tab.wsFlows.set(requestId, flowPromise);
		if (tab.wsFlows.size > 200) {
			const oldest = tab.wsFlows.keys().next().value;
			if (oldest !== undefined) tab.wsFlows.delete(oldest);
		}
		const queued = tab.wsQueuedMessages.get(requestId);
		if (queued !== undefined) {
			tab.wsQueuedMessages.delete(requestId);
			for (const message of queued) this.enqueueWsMessage(flowPromise, message);
		}
	}

	private onWebSocketFrame(tab: TabState, params: Record<string, unknown>, direction: "sent" | "received"): void {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const response = isRecord(params.response) ? params.response : null;
		if (requestId === null || response === null) return;
		const opcodeNumber = numberOrNull(response.opcode);
		const opcode: "text" | "binary" = opcodeNumber === 1 ? "text" : "binary";
		const payloadData = typeof response.payloadData === "string" ? response.payloadData : "";
		const payload = opcode === "text" ? Buffer.from(payloadData, "utf8") : Buffer.from(payloadData, "base64");
		const truncated = payload.length > LIMITS.captureBodyCdpMax;
		const retained = truncated ? payload.subarray(0, LIMITS.captureBodyCdpMax) : payload;
		const message: BrowserWsMessage = {
			direction,
			atMs: Date.now(),
			opcode,
			payload: retained,
			size: payload.length,
			truncated,
		};
		tab.lastNetworkActivity = Date.now();
		const flowPromise = tab.wsFlows.get(requestId);
		if (flowPromise === undefined) {
			const queue = tab.wsQueuedMessages.get(requestId) ?? [];
			queue.push(message);
			if (queue.length > 1000) queue.shift();
			tab.wsQueuedMessages.set(requestId, queue);
			return;
		}
		this.enqueueWsMessage(flowPromise, message);
	}

	private enqueueWsMessage(flowPromise: Promise<string | null>, message: BrowserWsMessage): void {
		const sink = this.options.onFlowMessage;
		if (sink === undefined) return;
		this.captureChain = this.captureChain
			.then(async () => {
				const flowId = await flowPromise;
				if (flowId !== null) await sink(flowId, message);
			})
			.catch(() => {
				// Capture failures are audited elsewhere; never break the CDP pipe.
			});
	}

	private finalizePending(
		tab: TabState,
		pending: PendingRequest,
		response: ExchangeResponseInput | null,
		error: { code: string; message: string } | null,
	): Promise<string | null> {
		const requestHeaders = mergeHeaders(pending.headers, pending.extraRequestHeaders ?? []);
		const capture: BrowserCapturedFlow = {
			tabId: tab.tabId,
			startedAt: pending.startedAt,
			durationMs: Math.max(0, Date.now() - pending.startedAt),
			request: {
				method: pending.method,
				url: pending.url,
				httpVersion: null,
				headers: requestHeaders,
				body: pending.body,
				...(pending.body === null ? {} : { bodySize: pending.body.length }),
				bodyTruncated: false,
			},
			response,
			error,
		};
		const sink = this.options.onFlow;
		if (sink === undefined) return Promise.resolve(null);
		const run = this.captureChain
			.then(async (): Promise<string | null> => {
				const flowId = await sink(capture);
				this.recentFlows.push({
					flowId,
					tabId: capture.tabId,
					method: capture.request.method.toUpperCase(),
					url: normalizeUrlForMatch(capture.request.url),
					startedAt: capture.startedAt,
				});
				if (this.recentFlows.length > 200) this.recentFlows.shift();
				for (const waiter of [...this.flowWaiters]) {
					if (
						waiter.tabId === capture.tabId &&
						waiter.method === capture.request.method.toUpperCase() &&
						waiter.url === normalizeUrlForMatch(capture.request.url) &&
						capture.startedAt >= waiter.minStartedAt
					) {
						waiter.resolve(flowId);
					}
				}
				return flowId;
			})
			.catch((): string | null => null);
		this.captureChain = run.then(() => undefined);
		return run;
	}

	private onFrameNavigated(tab: TabState, params: Record<string, unknown>): void {
		const frame = isRecord(params.frame) ? params.frame : null;
		if (frame === null) return;
		const parentId = frame.parentId;
		if (parentId === undefined || parentId === null) {
			if (tab.snapshot !== null) {
				void this.releaseObject(tab, tab.snapshot.elementsObjectId);
				tab.snapshot = null;
			}
			tab.isolatedContextId = null;
			if (typeof frame.id === "string") tab.frameId = frame.id;
			if (typeof frame.url === "string") tab.url = frame.url;
		}
	}

	private firePageEvent(tab: TabState, event: string): void {
		for (const waiter of [...tab.pageEventWaiters]) {
			if (waiter.events.has(event)) waiter.resolve();
		}
	}

	private onConsoleApi(tab: TabState, params: Record<string, unknown>): void {
		const type = typeof params.type === "string" ? params.type : "log";
		const level = mapConsoleType(type);
		const args = Array.isArray(params.args) ? params.args : [];
		const text = args.map((arg) => formatRemoteObject(arg)).join(" ");
		const stackTrace = isRecord(params.stackTrace) ? params.stackTrace : null;
		const frame =
			stackTrace !== null && Array.isArray(stackTrace.callFrames) && isRecord(stackTrace.callFrames[0])
				? stackTrace.callFrames[0]
				: null;
		this.pushConsole(tab, level, text, frame);
	}

	private onExceptionThrown(tab: TabState, params: Record<string, unknown>): void {
		const details = isRecord(params.exceptionDetails) ? params.exceptionDetails : null;
		if (details === null) return;
		const exception = isRecord(details.exception) ? details.exception : null;
		const text =
			exception !== null && typeof exception.description === "string"
				? exception.description
				: typeof details.text === "string"
					? details.text
					: "Uncaught exception";
		this.pushConsole(tab, "error", text, details);
	}

	private onLogEntry(tab: TabState, params: Record<string, unknown>): void {
		const entry = isRecord(params.entry) ? params.entry : null;
		if (entry === null) return;
		const text = typeof entry.text === "string" ? entry.text : "";
		const levelRaw = typeof entry.level === "string" ? entry.level : "info";
		const level: ConsoleEntry["level"] = levelRaw === "error" ? "error" : levelRaw === "warning" ? "warn" : "info";
		const url = typeof entry.url === "string" ? entry.url : undefined;
		const line = isFiniteNumber(entry.lineNumber) ? Math.round(entry.lineNumber) : undefined;
		this.pushConsole(tab, level, text, { url, lineNumber: line });
	}

	private pushConsole(
		tab: TabState,
		level: ConsoleEntry["level"],
		textInput: string,
		frame: Record<string, unknown> | null,
	): void {
		const text = textInput.length > 4096 ? `${textInput.slice(0, 4096)}…` : textInput;
		const entry: ConsoleEntry = { seq: tab.nextConsoleSeq++, level, text };
		if (frame !== null) {
			const url = typeof frame.url === "string" ? frame.url : undefined;
			if (url !== undefined && url !== "") entry.url = url;
			if (isFiniteNumber(frame.lineNumber)) entry.line = Math.round(frame.lineNumber) + 1;
		}
		tab.consoleEntries.push(entry);
		if (tab.consoleEntries.length > LIMITS.consoleEntriesStored) tab.consoleEntries.shift();
	}

	private async onFetchPaused(tab: TabState, params: Record<string, unknown>): Promise<void> {
		const requestId = typeof params.requestId === "string" ? params.requestId : null;
		const request = isRecord(params.request) ? params.request : null;
		if (requestId === null || request === null) return;
		const url = typeof request.url === "string" ? request.url : "";
		const method = typeof request.method === "string" ? request.method.toUpperCase() : "GET";
		const resourceType = typeof params.resourceType === "string" ? params.resourceType : "Other";
		const isDocument = resourceType === "Document";
		if (this.closed) return;
		if (!isDocument && (this.options.subresourcePolicy?.() ?? "observe") !== "block_outside") {
			await this.send(tab, "Fetch.continueRequest", { requestId }).catch(() => undefined);
			return;
		}
		const networkId = typeof params.networkId === "string" ? params.networkId : requestId;
		let allowed = false;
		let denied: { reason: ScopeDenyReason; message: string } | null = null;
		try {
			const check = await this.options.checkNavigation(url, method);
			if (check.kind === "allowed") {
				allowed = true;
			} else if (check.kind === "denied") {
				denied = { reason: check.reason, message: check.message };
			} else {
				denied = { reason: "not_in_scope", message: check.message };
			}
		} catch (error) {
			denied = { reason: "not_in_scope", message: error instanceof Error ? error.message : String(error) };
		}
		if (allowed) {
			await this.send(tab, "Fetch.continueRequest", { requestId }).catch(() => undefined);
			return;
		}
		tab.blockedNetworkIds.add(requestId);
		tab.blockedNetworkIds.add(networkId);
		tab.pending.delete(requestId);
		tab.pending.delete(networkId);
		const info = denied ?? { reason: "not_in_scope" as ScopeDenyReason, message: "Navigation blocked by scope" };
		if (isDocument) this.recordBlocked(tab, url, info.reason, info.message);
		else this.options.onSubresourceBlocked?.(url, info.message);
		await this.send(tab, "Fetch.failRequest", { requestId, errorReason: "BlockedByClient" }).catch(() => undefined);
	}
}

function throwIfPageException(response: Record<string, unknown>): void {
	const detailsRaw = response.exceptionDetails;
	if (detailsRaw === undefined || detailsRaw === null) return;
	const details = isRecord(detailsRaw) ? detailsRaw : null;
	const exception = details !== null && isRecord(details.exception) ? details.exception : null;
	const text =
		exception !== null && typeof exception.description === "string"
			? exception.description
			: details !== null && typeof details.text === "string"
				? details.text
				: "Page script error";
	throw new HienaError("internal", `Page evaluation failed: ${text.slice(0, 300)}`);
}

function isStaleContextError(error: unknown): boolean {
	if (!(error instanceof HienaError)) return false;
	return /Cannot find (?:context|object)|Could not find object|Execution context was destroyed|Inspected target navigated|No frame with given id|Frame with the given id was not found|Invalid object id/i.test(
		error.message,
	);
}

function buildHeadlessUserAgentOverride(version: Record<string, unknown>): UserAgentOverride | null {
	const raw = typeof version.userAgent === "string" ? version.userAgent : "";
	const userAgent = raw.replace(/HeadlessChrome\//g, "Chrome/");
	if (raw === userAgent || !/Chrome\/[\d.]+/.test(userAgent)) return null;
	const fullVersion = /Chrome\/([\d.]+)/.exec(userAgent)?.[1] ?? "120.0.0.0";
	const major = fullVersion.split(".")[0] ?? "120";
	const isMac = userAgent.includes("Macintosh");
	const isWindows = userAgent.includes("Windows");
	const platform = isMac ? "macOS" : isWindows ? "Windows" : "Linux";
	const navigatorPlatform = isMac ? "MacIntel" : isWindows ? "Win32" : "Linux x86_64";
	return {
		userAgent,
		platform: navigatorPlatform,
		metadata: {
			brands: [
				{ brand: "Google Chrome", version: major },
				{ brand: "Not/A)Brand", version: "8" },
				{ brand: "Chromium", version: major },
			],
			fullVersionList: [
				{ brand: "Google Chrome", version: fullVersion },
				{ brand: "Not/A)Brand", version: "8.0.0.0" },
				{ brand: "Chromium", version: fullVersion },
			],
			platform,
			platformVersion: isMac ? "15.0.0" : isWindows ? "10.0.0" : "6.0.0",
			architecture: process.arch === "arm64" ? "arm" : "x86",
			model: "",
			mobile: false,
			bitness: "64",
			wow64: false,
		},
	};
}

function scopeDeniedFromNavGuard(blocked: BlockedNavigation): HienaError {
	return new HienaError("scope_denied", blocked.message, {
		reason: blocked.reason === "private_address" ? "private_address" : "redirect_blocked",
		url: blocked.url,
		blockedUrl: blocked.url,
	});
}

function scopeDeniedFromBlocked(blocked: BlockedNavigation): HienaError {
	return new HienaError("scope_denied", blocked.message, {
		reason: blocked.reason,
		url: blocked.url,
		blockedUrl: blocked.url,
	});
}

function expectString(record: Record<string, unknown>, key: string): string {
	const value = record[key];
	if (typeof value !== "string") throw new HienaError("browser_unavailable", `CDP response missing ${key}`);
	return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isFiniteNumber(value: unknown): value is number {
	return typeof value === "number" && Number.isFinite(value);
}

function numberOrNull(value: unknown): number | null {
	return isFiniteNumber(value) ? value : null;
}

function headerPairsFromObject(value: unknown): HeaderPair[] {
	if (!isRecord(value)) return [];
	const pairs: HeaderPair[] = [];
	for (const [name, item] of Object.entries(value)) {
		if (typeof item === "string") pairs.push([name, item]);
	}
	return pairs;
}

function mergeHeaders(base: HeaderPair[], extra: HeaderPair[]): HeaderPair[] {
	if (extra.length === 0) return base;
	const mappedExtra: HeaderPair[] = [];
	const extraNames = new Set<string>();
	for (const [name, value] of extra) {
		if (name.startsWith(":")) {
			if (name === ":authority" && !extraNames.has("host")) {
				extraNames.add("host");
				mappedExtra.push(["Host", value]);
			}
			continue;
		}
		extraNames.add(name.toLowerCase());
		mappedExtra.push([name, value]);
	}
	const filtered = base.filter(([name]) => !extraNames.has(name.toLowerCase()));
	return [...filtered, ...mappedExtra];
}

function isHttpUrl(raw: string): boolean {
	return raw.startsWith("http://") || raw.startsWith("https://");
}

function httpEquivalentWebSocketUrl(raw: string): string | null {
	if (isHttpUrl(raw)) return normalizeUrlForMatch(raw);
	let parsed: URL;
	try {
		parsed = new URL(raw);
	} catch {
		return null;
	}
	if (parsed.protocol === "ws:") parsed.protocol = "http:";
	else if (parsed.protocol === "wss:") parsed.protocol = "https:";
	else return null;
	return parsed.toString();
}

function normalizeUrlForMatch(raw: string): string {
	try {
		return new URL(raw).toString();
	} catch {
		return raw;
	}
}

function mapCdpNetworkError(errorText: string): string {
	if (errorText.includes("NAME_NOT_RESOLVED") || errorText.includes("DNS")) return "dns_failure";
	if (errorText.includes("CONNECTION_REFUSED")) return "connection_refused";
	if (errorText.includes("CONNECTION_RESET") || errorText.includes("EMPTY_RESPONSE")) return "connection_reset";
	if (errorText.includes("TIMED_OUT") || errorText.includes("TIMEOUT")) return "timeout";
	if (errorText.includes("CERT_") || errorText.includes("SSL_") || errorText.includes("TLS")) return "tls_failure";
	return "protocol_error";
}

function mapConsoleType(type: string): ConsoleEntry["level"] {
	if (type === "warning") return "warn";
	if (type === "error" || type === "assert") return "error";
	if (type === "info") return "info";
	if (type === "debug" || type === "trace") return "debug";
	return "log";
}

function formatRemoteObject(value: unknown): string {
	if (isRecord(value)) {
		if ("value" in value) {
			const item = value.value;
			if (typeof item === "string") return item;
			if (item === null || typeof item === "number" || typeof item === "boolean") return String(item);
			try {
				return JSON.stringify(item).slice(0, 1000);
			} catch {
				return String(item);
			}
		}
		if (typeof value.unserializableValue === "string") return value.unserializableValue;
		if (typeof value.description === "string") return value.description;
		if (typeof value.type === "string") return value.type;
	}
	return String(value);
}

function parseKeySpec(spec: string): { key: string; code: string; keyCode: number; modifiers: number; text?: string } {
	const parts = spec.split("+").map((part) => part.trim());
	const keyToken = parts.pop();
	if (keyToken === undefined || keyToken === "") throw new HienaError("invalid_arguments", `Invalid key: ${spec}`);
	let modifiers = 0;
	for (const part of parts) {
		const lower = part.toLowerCase();
		if (lower === "mod") modifiers |= process.platform === "darwin" ? 4 : 2;
		else if (lower === "ctrl" || lower === "control") modifiers |= 2;
		else if (lower === "alt" || lower === "option") modifiers |= 1;
		else if (lower === "shift") modifiers |= 8;
		else throw new HienaError("invalid_arguments", `Unsupported modifier in key chord: ${part}`);
	}
	const named = KEY_DEFINITIONS[keyToken];
	if (named !== undefined) {
		return {
			key: named.key,
			code: named.code,
			keyCode: named.keyCode,
			modifiers,
			...(named.text === undefined ? {} : { text: named.text }),
		};
	}
	if (/^[a-zA-Z]$/.test(keyToken)) {
		const upper = keyToken.toUpperCase();
		const shift = (modifiers & 8) !== 0;
		return {
			key: shift ? upper : keyToken.toLowerCase(),
			code: `Key${upper}`,
			keyCode: upper.charCodeAt(0),
			modifiers,
			...(shift ? { text: upper } : {}),
		};
	}
	throw new HienaError("invalid_arguments", `Unsupported key: ${keyToken}`);
}

function abortError(): Error {
	const error = new Error("Aborted");
	error.name = "AbortError";
	return error;
}

function throwIfAborted(signal?: AbortSignal): void {
	if (signal?.aborted === true) throw abortError();
}

function delay(ms: number, signal?: AbortSignal): Promise<void> {
	return new Promise<void>((resolve, reject) => {
		if (signal?.aborted === true) {
			reject(abortError());
			return;
		}
		const timer = setTimeout(() => {
			signal?.removeEventListener("abort", onAbort);
			resolve();
		}, ms);
		const onAbort = () => {
			clearTimeout(timer);
			reject(abortError());
		};
		signal?.addEventListener("abort", onAbort, { once: true });
	});
}
