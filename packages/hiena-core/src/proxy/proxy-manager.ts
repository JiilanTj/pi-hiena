// Per-engagement mitmproxy sidecar supervisor: loopback-only mitmdump, unix socket ingestion, flow/WS capture.

import { type ChildProcess, spawn } from "node:child_process";
import { chmodSync, existsSync, unlinkSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { HienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";
import type { HienaPaths } from "../paths.ts";
import type { HeaderPair } from "../store/types.ts";
import { type CaInfo, findMitmdump, readCaInfo, readMitmdumpVersion } from "./ca.ts";

/** One flow envelope sent by the mitmproxy addon. */
export interface ProxyFlowEnvelopeInput {
	startedAt: number;
	durationMs: number;
	request: {
		method: string;
		url: string;
		httpVersion: string | null;
		headers: HeaderPair[];
		bodyBase64: string | null;
		bodySize: number | null;
		bodyTruncated: boolean;
	};
	response: {
		status: number;
		httpVersion: string | null;
		mime: string | null;
		headers: HeaderPair[];
		bodyBase64: string | null;
		bodySize: number | null;
		bodyTruncated: boolean;
	} | null;
	error: { code: string; message: string } | null;
}

/** One WebSocket frame envelope sent by the mitmproxy addon. */
export interface ProxyWsMessageInput {
	direction: "sent" | "received";
	atMs: number;
	opcode: "text" | "binary";
	size: number;
	bodyBase64: string | null;
	truncated: boolean;
}

/** Service callbacks the proxy manager records through. */
export interface ProxyBindings {
	recordFlow(flow: ProxyFlowEnvelopeInput): Promise<string>;
	recordWsMessage(flowId: string, message: ProxyWsMessageInput): Promise<void>;
	capturedFlowCount(): number;
	onCaptureDropped(delta: number, reason: string): void;
	onLifecycle(event: "exited" | "hello_mismatch", detail: Record<string, unknown>): void;
}

export interface ProxyManagerOptions {
	paths: HienaPaths;
	engagementId: string;
	addonPath: string;
	confdir: string;
	mitmdumpPath?: string;
	bindings: ProxyBindings;
}

export interface ProxyManagerStatus {
	available: boolean;
	version: string | null;
	running: boolean;
	pid: number | null;
	address: string | null;
	port: number | null;
	capturedFlows: number;
	droppedFlows: number;
	ca: {
		trusted: boolean;
		fingerprint: string | null;
		certPath: string | null;
	};
}

type ProxyEnvelope =
	| { type: "hello"; version: number }
	| { type: "flow"; flow: ProxyFlowEnvelopeInput }
	| { type: "ws_open"; key: string; flow: ProxyFlowEnvelopeInput }
	| { type: "ws_message"; key: string; message: ProxyWsMessageInput }
	| { type: "stats"; droppedFlows: number };

const DEFAULT_PROXY_PORT = 8080;
const HELLO_TIMEOUT_MS = 8000;

/** Unix socket path for one engagement's proxy capture stream (short name keeps under macOS's 104-byte limit). */
export function proxySocketFile(paths: HienaPaths, engagementId: string): string {
	return join(paths.runDir, `px-${engagementId.slice(-8)}.sock`);
}

/** Supervises one mitmdump process and its unix-socket capture stream. */
export class ProxyManager {
	private readonly options: ProxyManagerOptions;
	private readonly socketFile: string;
	private child: ChildProcess | null = null;
	private port: number | null = null;
	private server: Server | null = null;
	private connections = new Set<Socket>();
	private ingestChain: Promise<void> = Promise.resolve();
	private wsKeys = new Map<string, string>();
	private droppedFlows = 0;
	private stopping = false;
	private stderrTail: string[] = [];
	private helloPending: { resolve: () => void; reject: (error: HienaError) => void } | null = null;
	private versionCache: { path: string; version: string | null } | null = null;

	constructor(options: ProxyManagerOptions) {
		this.options = options;
		this.socketFile = proxySocketFile(options.paths, options.engagementId);
	}

	/** True while the mitmdump child is alive. */
	get running(): boolean {
		return this.child !== null && this.child.exitCode === null;
	}

	/** Proxy URL for a browser launched while the proxy runs. */
	get proxyUrl(): string | null {
		return this.running && this.port !== null ? `http://127.0.0.1:${this.port}` : null;
	}

	/** Current port while running. */
	get listenPort(): number | null {
		return this.running ? this.port : null;
	}

	/** Resolves the mitmdump executable path from the option override or PATH. */
	private resolveExecutable(): string | null {
		const configured = this.options.mitmdumpPath;
		if (configured !== undefined) return existsSync(configured) ? configured : null;
		return findMitmdump();
	}

	private resolveVersion(path: string): string | null {
		if (this.versionCache !== null && this.versionCache.path === path) return this.versionCache.version;
		const version = readMitmdumpVersion(path);
		this.versionCache = { path, version };
		return version;
	}

	/** Reports availability, running state, capture counts, and CA trust status. */
	status(): ProxyManagerStatus {
		const executable = this.resolveExecutable();
		const ca: CaInfo | null = readCaInfo(this.options.confdir);
		return {
			available: executable !== null,
			version: executable === null ? null : this.resolveVersion(executable),
			running: this.running,
			pid: this.running ? (this.child?.pid ?? null) : null,
			address: this.running && this.port !== null ? `127.0.0.1:${this.port}` : null,
			port: this.running ? this.port : null,
			capturedFlows: this.options.bindings.capturedFlowCount(),
			droppedFlows: this.droppedFlows,
			ca: {
				trusted: ca?.trusted ?? false,
				fingerprint: ca?.fingerprint256 ?? null,
				certPath: ca?.certPath ?? null,
			},
		};
	}

	/** Starts mitmdump bound to 127.0.0.1 and waits for the addon handshake. */
	async start(portInput?: number): Promise<ProxyManagerStatus> {
		if (this.running) throw new HienaError("invalid_arguments", "Proxy is already running");
		const port = portInput ?? DEFAULT_PROXY_PORT;
		if (!Number.isInteger(port) || port < 1 || port > 65535) {
			throw new HienaError("invalid_arguments", `Invalid proxy port: ${String(portInput)}`);
		}
		const executable = this.resolveExecutable();
		if (executable === null) {
			throw new HienaError(
				"proxy_unavailable",
				"mitmdump not found. Install mitmproxy (Homebrew, pipx, or a venv) or set HIENA_MITMDUMP_PATH.",
			);
		}
		if (!existsSync(this.options.addonPath)) {
			throw new HienaError("proxy_unavailable", `Proxy addon not found: ${this.options.addonPath}`);
		}
		this.droppedFlows = 0;
		this.stderrTail = [];
		this.stopping = false;
		this.wsKeys.clear();
		await this.startSocketServer();
		const helloPromise = new Promise<void>((resolve, reject) => {
			this.helloPending = { resolve, reject };
		});
		const args = [
			"--quiet",
			"--listen-host",
			"127.0.0.1",
			"--listen-port",
			String(port),
			"--set",
			`confdir=${this.options.confdir}`,
			"--scripts",
			this.options.addonPath,
		];
		const child = spawn(executable, args, {
			env: {
				...process.env,
				HIENA_PROXY_SOCKET: this.socketFile,
				HIENA_PROXY_CAPTURE_CAP: String(LIMITS.captureBodyHttpMax),
				HIENA_PROXY_QUEUE_LIMIT: "256",
			},
			stdio: ["ignore", "ignore", "pipe"],
		});
		this.child = child;
		this.port = port;
		const stderr = child.stderr;
		if (stderr !== null) {
			stderr.on("data", (chunk: Buffer) => {
				const lines = chunk.toString("utf8").split("\n");
				for (const line of lines) {
					const trimmed = line.trim();
					if (trimmed === "") continue;
					this.stderrTail.push(trimmed);
					if (this.stderrTail.length > 12) this.stderrTail.shift();
				}
			});
		}
		child.on("error", (error) => {
			this.handleChildExit(null, null, `spawn error: ${error.message}`);
		});
		child.on("exit", (code, signal) => {
			this.handleChildExit(code, signal);
		});
		let timer: NodeJS.Timeout | undefined;
		try {
			await Promise.race([
				helloPromise,
				new Promise<never>((_, reject) => {
					timer = setTimeout(() => {
						reject(
							new HienaError("proxy_unavailable", "mitmdump did not connect to the Hiena proxy socket in time"),
						);
					}, HELLO_TIMEOUT_MS);
				}),
			]);
		} catch (error) {
			await this.stop();
			if (error instanceof HienaError) {
				const detail = this.stderrTail.at(-1);
				throw new HienaError(error.code, detail === undefined ? error.message : `${error.message}: ${detail}`);
			}
			throw error;
		} finally {
			if (timer !== undefined) clearTimeout(timer);
		}
		return this.status();
	}

	/** Stops mitmdump and closes the capture socket. */
	async stop(): Promise<boolean> {
		const child = this.child;
		const wasRunning = child !== null && child.exitCode === null;
		this.helloPending?.reject(new HienaError("proxy_unavailable", "Proxy stopped"));
		this.helloPending = null;
		this.stopping = true;
		if (child !== null && child.exitCode === null) {
			child.kill("SIGTERM");
			await new Promise<void>((resolve) => {
				const timer = setTimeout(() => {
					if (child.exitCode === null) child.kill("SIGKILL");
					resolve();
				}, 2000);
				child.once("exit", () => {
					clearTimeout(timer);
					resolve();
				});
			});
		}
		this.child = null;
		this.port = null;
		await this.closeSocketServer();
		await this.ingestChain.catch(() => undefined);
		this.stopping = false;
		return wasRunning;
	}

	/** Alias of stop() for service shutdown. */
	async close(): Promise<void> {
		await this.stop();
	}

	/** Awaits queued capture ingest work (used by tests). */
	async flushCaptures(): Promise<void> {
		await this.ingestChain;
	}

	private async startSocketServer(): Promise<void> {
		if (existsSync(this.socketFile)) {
			try {
				unlinkSync(this.socketFile);
			} catch {
				// listen() reports the real error
			}
		}
		const server = createServer((socket) => this.handleConnection(socket));
		await new Promise<void>((resolve, reject) => {
			const onError = (error: Error) => {
				server.off("listening", onListening);
				reject(error);
			};
			const onListening = () => {
				server.off("error", onError);
				resolve();
			};
			server.once("error", onError);
			server.once("listening", onListening);
			server.listen(this.socketFile);
		});
		chmodSync(this.socketFile, 0o600);
		this.server = server;
	}

	private async closeSocketServer(): Promise<void> {
		const server = this.server;
		this.server = null;
		for (const socket of this.connections) socket.destroy();
		this.connections.clear();
		if (server !== null) {
			await new Promise<void>((resolve) => server.close(() => resolve()));
		}
		try {
			if (existsSync(this.socketFile)) unlinkSync(this.socketFile);
		} catch {
			// ignore
		}
	}

	private handleConnection(socket: Socket): void {
		this.connections.add(socket);
		let buffer = "";
		socket.setEncoding("utf8");
		socket.on("data", (chunk: string) => {
			buffer += chunk;
			for (;;) {
				const newline = buffer.indexOf("\n");
				if (newline === -1) break;
				const line = buffer.slice(0, newline);
				buffer = buffer.slice(newline + 1);
				this.ingestLine(line);
			}
			if (buffer.length > 64 * 1024 * 1024) {
				buffer = "";
				socket.destroy();
			}
		});
		socket.on("error", () => {
			// proxy connections close on shutdown or crash
		});
		socket.on("close", () => {
			this.connections.delete(socket);
		});
	}

	private ingestLine(line: string): void {
		const trimmed = line.trim();
		if (trimmed === "") return;
		let parsed: unknown;
		try {
			parsed = JSON.parse(trimmed);
		} catch {
			this.options.bindings.onCaptureDropped(1, "parse_error");
			return;
		}
		const envelope = parseProxyEnvelope(parsed);
		if (envelope === null) {
			this.options.bindings.onCaptureDropped(1, "parse_error");
			return;
		}
		this.ingestChain = this.ingestChain
			.then(() => this.ingestEnvelope(envelope))
			.catch((error: unknown) => {
				const message = error instanceof Error ? error.message : String(error);
				this.options.bindings.onCaptureDropped(1, `ingest_error: ${message.slice(0, 120)}`);
			});
	}

	private async ingestEnvelope(envelope: ProxyEnvelope): Promise<void> {
		if (envelope.type === "hello") {
			if (envelope.version !== 1) {
				this.options.bindings.onLifecycle("hello_mismatch", { version: envelope.version });
				this.helloPending?.reject(
					new HienaError("proxy_unavailable", `Unsupported proxy addon protocol version: ${envelope.version}`),
				);
				this.helloPending = null;
				return;
			}
			this.helloPending?.resolve();
			this.helloPending = null;
			return;
		}
		if (envelope.type === "stats") {
			if (envelope.droppedFlows > this.droppedFlows) {
				const delta = envelope.droppedFlows - this.droppedFlows;
				this.droppedFlows = envelope.droppedFlows;
				this.options.bindings.onCaptureDropped(delta, "proxy_queue");
			}
			return;
		}
		if (envelope.type === "flow") {
			await this.options.bindings.recordFlow(envelope.flow);
			return;
		}
		if (envelope.type === "ws_open") {
			const flowId = await this.options.bindings.recordFlow(envelope.flow);
			this.wsKeys.set(envelope.key, flowId);
			if (this.wsKeys.size > 500) {
				const oldest = this.wsKeys.keys().next().value;
				if (oldest !== undefined) this.wsKeys.delete(oldest);
			}
			return;
		}
		const flowId = this.wsKeys.get(envelope.key);
		if (flowId === undefined) {
			this.options.bindings.onCaptureDropped(1, "ws_message_without_flow");
			return;
		}
		await this.options.bindings.recordWsMessage(flowId, envelope.message);
	}

	private handleChildExit(code: number | null, signal: NodeJS.Signals | null, overrideMessage?: string): void {
		const child = this.child;
		if (child === null) return;
		this.child = null;
		const wasStopping = this.stopping;
		const stderrTail = this.stderrTail.join(" | ");
		const reason =
			overrideMessage ??
			`mitmdump exited (code ${code ?? "null"}, signal ${signal ?? "null"})${stderrTail === "" ? "" : `: ${stderrTail}`}`;
		this.helloPending?.reject(new HienaError("proxy_unavailable", reason));
		this.helloPending = null;
		this.port = null;
		void this.closeSocketServer();
		this.wsKeys.clear();
		if (!wasStopping) {
			this.options.bindings.onLifecycle("exited", {
				code,
				signal,
				message: reason.slice(0, 500),
			});
		}
	}
}

/** Validates one addon NDJSON message at the wire boundary. */
export function parseProxyEnvelope(value: unknown): ProxyEnvelope | null {
	if (!isRecord(value) || typeof value.type !== "string") return null;
	if (value.type === "hello") {
		if (typeof value.version !== "number") return null;
		return { type: "hello", version: value.version };
	}
	if (value.type === "stats") {
		if (typeof value.droppedFlows !== "number" || !Number.isFinite(value.droppedFlows) || value.droppedFlows < 0) {
			return null;
		}
		return { type: "stats", droppedFlows: Math.floor(value.droppedFlows) };
	}
	if (value.type === "flow") {
		const flow = parseFlowEnvelope(value.flow);
		return flow === null ? null : { type: "flow", flow };
	}
	if (value.type === "ws_open") {
		if (typeof value.key !== "string" || value.key === "") return null;
		const flow = parseFlowEnvelope(value.flow);
		return flow === null ? null : { type: "ws_open", key: value.key, flow };
	}
	if (value.type === "ws_message") {
		if (typeof value.key !== "string" || value.key === "") return null;
		const message = parseWsMessage(value);
		return message === null ? null : { type: "ws_message", key: value.key, message };
	}
	return null;
}

function parseFlowEnvelope(value: unknown): ProxyFlowEnvelopeInput | null {
	if (!isRecord(value)) return null;
	const startedAt = finiteNumber(value.startedAt, 0);
	const durationMs = finiteNumber(value.durationMs, 0);
	const request = parseFlowRequest(value.request);
	if (request === null) return null;
	const response = value.response === null || value.response === undefined ? null : parseFlowResponse(value.response);
	if (value.response !== null && value.response !== undefined && response === null) return null;
	let error: { code: string; message: string } | null = null;
	if (value.error !== null && value.error !== undefined) {
		if (!isRecord(value.error) || typeof value.error.code !== "string" || typeof value.error.message !== "string") {
			return null;
		}
		error = { code: value.error.code, message: value.error.message };
	}
	return { startedAt, durationMs, request, response, error };
}

function parseFlowRequest(value: unknown): ProxyFlowEnvelopeInput["request"] | null {
	if (!isRecord(value)) return null;
	if (typeof value.method !== "string" || typeof value.url !== "string" || value.method === "" || value.url === "")
		return null;
	const headers = parseHeaderPairs(value.headers);
	if (headers === null) return null;
	const body = parseBodyFields(value);
	if (body === null) return null;
	return {
		method: value.method.toUpperCase(),
		url: value.url,
		httpVersion: typeof value.httpVersion === "string" ? value.httpVersion : null,
		headers,
		...body,
	};
}

function parseFlowResponse(value: unknown): ProxyFlowEnvelopeInput["response"] {
	if (!isRecord(value)) return null;
	const status = typeof value.status === "number" && Number.isInteger(value.status) ? value.status : null;
	if (status === null) return null;
	const headers = parseHeaderPairs(value.headers);
	if (headers === null) return null;
	const body = parseBodyFields(value);
	if (body === null) return null;
	return {
		status,
		httpVersion: typeof value.httpVersion === "string" ? value.httpVersion : null,
		mime: typeof value.mime === "string" ? value.mime : null,
		headers,
		...body,
	};
}

function parseBodyFields(
	value: Record<string, unknown>,
): { bodyBase64: string | null; bodySize: number | null; bodyTruncated: boolean } | null {
	let bodyBase64: string | null = null;
	if (value.bodyBase64 !== undefined && value.bodyBase64 !== null) {
		if (typeof value.bodyBase64 !== "string") return null;
		bodyBase64 = value.bodyBase64;
	}
	let bodySize: number | null = null;
	if (value.bodySize !== undefined && value.bodySize !== null) {
		if (typeof value.bodySize !== "number" || !Number.isFinite(value.bodySize) || value.bodySize < 0) return null;
		bodySize = Math.floor(value.bodySize);
	}
	const bodyTruncated = value.bodyTruncated === true;
	return { bodyBase64, bodySize, bodyTruncated };
}

function parseWsMessage(value: Record<string, unknown>): ProxyWsMessageInput | null {
	if (value.direction !== "sent" && value.direction !== "received") return null;
	if (value.opcode !== "text" && value.opcode !== "binary") return null;
	if (typeof value.atMs !== "number" || !Number.isFinite(value.atMs)) return null;
	if (typeof value.size !== "number" || !Number.isFinite(value.size) || value.size < 0) return null;
	let bodyBase64: string | null = null;
	if (value.bodyBase64 !== undefined && value.bodyBase64 !== null) {
		if (typeof value.bodyBase64 !== "string") return null;
		bodyBase64 = value.bodyBase64;
	}
	return {
		direction: value.direction,
		atMs: Math.floor(value.atMs),
		opcode: value.opcode,
		size: Math.floor(value.size),
		bodyBase64,
		truncated: value.truncated === true,
	};
}

function parseHeaderPairs(value: unknown): HeaderPair[] | null {
	if (!Array.isArray(value)) return null;
	const headers: HeaderPair[] = [];
	for (const entry of value) {
		if (!Array.isArray(entry) || entry.length !== 2 || typeof entry[0] !== "string" || typeof entry[1] !== "string") {
			return null;
		}
		headers.push([entry[0], entry[1]]);
	}
	return headers;
}

function finiteNumber(value: unknown, fallback: number): number {
	return typeof value === "number" && Number.isFinite(value) ? value : fallback;
}

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

export { DEFAULT_PROXY_PORT };
