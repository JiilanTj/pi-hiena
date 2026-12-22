// Loopback WebSocket bridge for the Hiena Chrome MV3 extension: pairing codes, install tokens, shared tabs, CDP.

import { createHash, randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type Server } from "node:http";
import { HienaError } from "../errors.ts";
import { ensureHienaHome, type HienaPaths, readJsonFile, writeJsonFile } from "../paths.ts";
import { acceptWebSocketUpgrade, type WsServerConnection } from "./ws-server.ts";

/** Info the extension sends for a tab it explicitly shares. */
export interface SharedTabInfo {
	shareId: string;
	tabId: number | string;
	url: string;
	title: string;
}

/** Callbacks the service wires to the browser controller. */
export interface ExtensionBridgeCallbacks {
	onTabShared(info: SharedTabInfo): Promise<void> | void;
	onTabUpdated(info: SharedTabInfo): void;
	onTabDetached(shareId: string): void;
	onCdpEvent(shareId: string, method: string, params: Record<string, unknown>): void;
}

export interface ExtensionBridgeOptions extends ExtensionBridgeCallbacks {
	paths: HienaPaths;
	port?: number;
	now?: () => number;
}

export interface ExtensionPairResult {
	url: string;
	code: string;
	expiresAt: number;
}

export interface ExtensionBridgeStatus {
	running: boolean;
	port: number | null;
	url: string | null;
	pairedClients: number;
	pendingPairing: boolean;
	sharedTabs: Array<{ shareId: string; url: string; title: string }>;
}

interface StoredClient {
	tokenHash: string;
	name: string;
	createdAt: number;
}

interface PendingCommand {
	resolve: (result: Record<string, unknown>) => void;
	reject: (error: HienaError) => void;
	timer: NodeJS.Timeout;
}

interface ExtensionConnection {
	connection: WsServerConnection;
	authenticated: boolean;
	name: string;
	shareIds: Set<string>;
	pending: Map<number, PendingCommand>;
	chain: Promise<void>;
}

interface SharedTabEntry {
	info: SharedTabInfo;
	client: ExtensionConnection;
}

const DEFAULT_BRIDGE_PORT = 7633;
const PAIRING_TTL_MS = 10 * 60 * 1000;
const PAIRING_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const MAX_TITLE = 200;
const MAX_URL = 2048;

function hashToken(token: string): string {
	return createHash("sha256").update(token, "utf8").digest("hex");
}

function normalizePairingCode(code: string): string {
	return code.replace(/[\s-]/g, "").toUpperCase();
}

function safeEqualString(a: string, b: string): boolean {
	const left = Buffer.from(a, "utf8");
	const right = Buffer.from(b, "utf8");
	if (left.length !== right.length) return false;
	return timingSafeEqual(left, right);
}

/** Loopback WebSocket server for paired Chrome extensions. */
export class ExtensionBridge {
	private readonly options: ExtensionBridgeOptions;
	private server: Server | null = null;
	private port: number | null = null;
	private clients: StoredClient[] = [];
	private connections = new Set<ExtensionConnection>();
	private sharedTabs = new Map<string, SharedTabEntry>();
	private pendingPairing: { code: string; expiresAt: number } | null = null;
	private nextCommandId = 1;
	private closed = false;

	constructor(options: ExtensionBridgeOptions) {
		this.options = options;
		this.clients = this.loadClients();
	}

	private now(): number {
		return this.options.now?.() ?? Date.now();
	}

	private loadClients(): StoredClient[] {
		const raw = readJsonFile<{ clients?: unknown }>(this.options.paths.chromeClientsFile);
		if (raw === undefined || !Array.isArray(raw.clients)) return [];
		const clients: StoredClient[] = [];
		for (const entry of raw.clients) {
			if (typeof entry !== "object" || entry === null) continue;
			const record = entry as Record<string, unknown>;
			if (
				typeof record.tokenHash !== "string" ||
				typeof record.name !== "string" ||
				typeof record.createdAt !== "number"
			) {
				continue;
			}
			clients.push({ tokenHash: record.tokenHash, name: record.name, createdAt: record.createdAt });
		}
		return clients;
	}

	private saveClients(): void {
		ensureHienaHome(this.options.paths);
		writeJsonFile(this.options.paths.chromeClientsFile, { clients: this.clients });
	}

	/** True while the bridge server is listening. */
	get running(): boolean {
		return this.server !== null && !this.closed;
	}

	/** Bridge status for CLI/status queries; never includes tokens or pairing codes. */
	status(): ExtensionBridgeStatus {
		return {
			running: this.running,
			port: this.port,
			url: this.port === null ? null : `ws://127.0.0.1:${this.port}/extension`,
			pairedClients: this.clients.length,
			pendingPairing: this.pendingPairing !== null,
			sharedTabs: [...this.sharedTabs.values()].map((entry) => ({
				shareId: entry.info.shareId,
				url: entry.info.url,
				title: entry.info.title,
			})),
		};
	}

	/** Starts the loopback bridge server if not already running. */
	async start(portInput?: number): Promise<ExtensionBridgeStatus> {
		if (this.closed) throw new HienaError("internal", "Extension bridge is closed");
		if (this.server !== null) {
			if (portInput !== undefined && this.port !== null && portInput !== 0 && portInput !== this.port) {
				throw new HienaError("invalid_arguments", `Extension bridge is already listening on port ${this.port}`);
			}
			return this.status();
		}
		const port = portInput ?? this.options.port ?? DEFAULT_BRIDGE_PORT;
		if (!Number.isInteger(port) || port < 0 || port > 65535) {
			throw new HienaError("invalid_arguments", `Invalid bridge port: ${String(portInput)}`);
		}
		const server = createServer((req, res) => {
			res.writeHead(404, { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store" });
			res.end(req.url === "/health" ? "ok" : "not found");
		});
		acceptWebSocketUpgrade(server, "/extension", (connection) => this.handleConnection(connection));
		await new Promise<void>((resolve, reject) => {
			const onError = (error: Error) => {
				server.off("listening", onListening);
				reject(new HienaError("internal", `Extension bridge listen failed: ${error.message}`));
			};
			const onListening = () => {
				server.off("error", onError);
				resolve();
			};
			server.once("error", onError);
			server.once("listening", onListening);
			server.listen(port, "127.0.0.1");
		});
		const address = server.address();
		if (address === null || typeof address === "string") {
			server.close();
			throw new HienaError("internal", "Extension bridge has no port");
		}
		this.server = server;
		this.port = address.port;
		return this.status();
	}

	/** Starts the bridge if needed and creates a fresh one-time pairing code (valid 10 minutes). */
	async pair(portInput?: number): Promise<ExtensionPairResult> {
		await this.start(portInput);
		const code = this.createPairingCode();
		return {
			url: `ws://127.0.0.1:${this.port}/extension`,
			code,
			expiresAt: this.pendingPairing?.expiresAt as number,
		};
	}

	private createPairingCode(): string {
		const bytes = randomBytes(8);
		let code = "";
		for (let index = 0; index < 8; index++) {
			code += PAIRING_ALPHABET[(bytes[index] as number) % PAIRING_ALPHABET.length];
		}
		const formatted = `${code.slice(0, 4)}-${code.slice(4)}`;
		this.pendingPairing = { code: normalizePairingCode(formatted), expiresAt: this.now() + PAIRING_TTL_MS };
		return formatted;
	}

	private handleConnection(connection: WsServerConnection): void {
		const client: ExtensionConnection = {
			connection,
			authenticated: false,
			name: "chrome",
			shareIds: new Set(),
			pending: new Map(),
			chain: Promise.resolve(),
		};
		this.connections.add(client);
		connection.onJson((value) => {
			client.chain = client.chain
				.then(() => this.handleMessage(client, value))
				.catch((error: unknown) => {
					const message = error instanceof Error ? error.message : String(error);
					connection.sendJson({ type: "error", code: "internal", message: message.slice(0, 200) });
				});
		});
		connection.onClose(() => this.cleanupConnection(client));
	}

	private cleanupConnection(client: ExtensionConnection): void {
		if (!this.connections.delete(client)) return;
		client.authenticated = false;
		for (const command of client.pending.values()) {
			clearTimeout(command.timer);
			command.reject(new HienaError("browser_unavailable", "Chrome extension disconnected"));
		}
		client.pending.clear();
		for (const shareId of [...client.shareIds]) {
			this.removeSharedTab(shareId);
		}
		client.shareIds.clear();
	}

	private removeSharedTab(shareId: string): void {
		const entry = this.sharedTabs.get(shareId);
		if (entry === undefined) return;
		this.sharedTabs.delete(shareId);
		entry.client.shareIds.delete(shareId);
		for (const command of entry.client.pending.values()) {
			// Commands are keyed by id and tied to the connection; share-specific pending map not tracked per share.
			void command;
		}
		this.options.onTabDetached(shareId);
	}

	private async handleMessage(client: ExtensionConnection, value: unknown): Promise<void> {
		if (typeof value !== "object" || value === null || Array.isArray(value)) return;
		const message = value as Record<string, unknown>;
		const type = typeof message.type === "string" ? message.type : "";
		if (!client.authenticated) {
			if (type === "pair") {
				this.handlePair(client, message);
				return;
			}
			if (type === "auth") {
				this.handleAuth(client, message);
				return;
			}
			client.connection.sendJson({ type: "error", code: "unauthorized", message: "Pair or authenticate first" });
			client.connection.close();
			return;
		}
		if (type === "tab_shared") {
			const info = this.parseSharedTab(message);
			if (info === null) {
				client.connection.sendJson({ type: "error", code: "invalid_arguments", message: "Invalid tab_shared" });
				return;
			}
			if (this.sharedTabs.has(info.shareId)) return;
			this.sharedTabs.set(info.shareId, { info, client });
			client.shareIds.add(info.shareId);
			void Promise.resolve(this.options.onTabShared(info)).catch(() => {
				// Controller registration errors (e.g. detach race) leave the bridge consistent; cleanup follows.
			});
			return;
		}
		if (type === "tab_updated") {
			const info = this.parseSharedTab(message);
			if (info === null) return;
			const entry = this.sharedTabs.get(info.shareId);
			if (entry === undefined || entry.client !== client) return;
			entry.info = info;
			this.options.onTabUpdated(info);
			return;
		}
		if (type === "tab_detached") {
			const shareId = typeof message.shareId === "string" ? message.shareId : null;
			if (shareId === null) return;
			const entry = this.sharedTabs.get(shareId);
			if (entry === undefined || entry.client !== client) return;
			this.removeSharedTab(shareId);
			this.rejectSharePending(client, "Shared tab detached");
			return;
		}
		if (type === "cdp_event") {
			const shareId = typeof message.shareId === "string" ? message.shareId : null;
			const method = typeof message.method === "string" ? message.method : null;
			const params =
				typeof message.params === "object" && message.params !== null && !Array.isArray(message.params)
					? (message.params as Record<string, unknown>)
					: {};
			if (shareId === null || method === null) return;
			const entry = this.sharedTabs.get(shareId);
			if (entry === undefined || entry.client !== client) return;
			this.options.onCdpEvent(shareId, method, params);
			return;
		}
		if (type === "cdp_result") {
			const id = typeof message.id === "number" ? message.id : null;
			if (id === null) return;
			const pending = client.pending.get(id);
			if (pending === undefined) return;
			client.pending.delete(id);
			clearTimeout(pending.timer);
			if (typeof message.error === "object" && message.error !== null) {
				const errorRecord = message.error as Record<string, unknown>;
				const errorText = typeof errorRecord.message === "string" ? errorRecord.message : "CDP command failed";
				pending.reject(new HienaError("browser_unavailable", `Extension CDP error: ${errorText.slice(0, 300)}`));
				return;
			}
			const result =
				typeof message.result === "object" && message.result !== null && !Array.isArray(message.result)
					? (message.result as Record<string, unknown>)
					: {};
			pending.resolve(result);
		}
	}

	private rejectSharePending(client: ExtensionConnection, message: string): void {
		for (const command of client.pending.values()) {
			clearTimeout(command.timer);
			command.reject(new HienaError("tab_not_found", message));
		}
		client.pending.clear();
	}

	private parseSharedTab(message: Record<string, unknown>): SharedTabInfo | null {
		const shareId = typeof message.shareId === "string" ? message.shareId.trim() : "";
		if (shareId === "" || shareId.length > 128) return null;
		const tabId = message.tabId;
		if (typeof tabId !== "number" && typeof tabId !== "string") return null;
		const url = typeof message.url === "string" ? message.url.slice(0, MAX_URL) : "";
		const title = typeof message.title === "string" ? message.title.slice(0, MAX_TITLE) : "";
		return { shareId, tabId, url, title };
	}

	private handlePair(client: ExtensionConnection, message: Record<string, unknown>): void {
		const codeInput = typeof message.code === "string" ? normalizePairingCode(message.code) : "";
		const pending = this.pendingPairing;
		if (pending === null || this.now() > pending.expiresAt) {
			this.pendingPairing = null;
			client.connection.sendJson({ type: "error", code: "invalid_code", message: "No active pairing code" });
			return;
		}
		if (!safeEqualString(codeInput, pending.code)) {
			client.connection.sendJson({ type: "error", code: "invalid_code", message: "Pairing code is invalid" });
			return;
		}
		this.pendingPairing = null;
		const token = randomBytes(32).toString("base64url");
		const name =
			typeof message.name === "string" && message.name.trim() !== "" ? message.name.trim().slice(0, 80) : "chrome";
		this.clients.push({ tokenHash: hashToken(token), name, createdAt: this.now() });
		this.saveClients();
		client.authenticated = true;
		client.name = name;
		client.connection.sendJson({ type: "paired", token, name });
	}

	private handleAuth(client: ExtensionConnection, message: Record<string, unknown>): void {
		const token = typeof message.token === "string" ? message.token : "";
		const hash = hashToken(token);
		const stored = this.clients.find((candidate) => safeEqualString(candidate.tokenHash, hash));
		if (stored === undefined) {
			client.connection.sendJson({ type: "error", code: "unauthorized", message: "Unknown extension token" });
			client.connection.close();
			return;
		}
		client.authenticated = true;
		client.name = stored.name;
		client.connection.sendJson({ type: "auth_ok", name: stored.name });
	}

	/** Sends one CDP command to a shared tab and resolves with its result. */
	sendCommand(
		shareId: string,
		method: string,
		params: Record<string, unknown> = {},
		timeoutMs = 30000,
	): Promise<Record<string, unknown>> {
		const entry = this.sharedTabs.get(shareId);
		if (entry === undefined) {
			return Promise.reject(new HienaError("tab_not_found", `Shared tab is not available: ${shareId}`));
		}
		const client = entry.client;
		return new Promise<Record<string, unknown>>((resolve, reject) => {
			const id = this.nextCommandId++;
			const timer = setTimeout(() => {
				client.pending.delete(id);
				reject(new HienaError("browser_unavailable", `Extension command timed out: ${method}`));
			}, timeoutMs);
			client.pending.set(id, { resolve, reject, timer });
			client.connection.sendJson({ type: "cdp_command", id, shareId, method, params });
		});
	}

	/** Asks the extension to detach a shared tab and removes it from the bridge immediately. */
	detachTab(shareId: string): void {
		const entry = this.sharedTabs.get(shareId);
		if (entry === undefined) return;
		this.removeSharedTab(shareId);
		this.rejectSharePending(entry.client, "Shared tab detached");
		entry.client.connection.sendJson({ type: "detach", shareId });
	}

	/** Closes the bridge, all connections, and every shared tab. */
	async close(): Promise<void> {
		if (this.closed) return;
		this.closed = true;
		this.pendingPairing = null;
		for (const connection of [...this.connections]) connection.connection.close();
		for (const client of [...this.connections]) this.cleanupConnection(client);
		for (const shareId of [...this.sharedTabs.keys()]) {
			this.removeSharedTab(shareId);
		}
		const server = this.server;
		this.server = null;
		this.port = null;
		if (server !== null) {
			server.closeAllConnections();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
	}
}
