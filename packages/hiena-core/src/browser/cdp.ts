// Minimal Chrome DevTools Protocol client over a spawned Chrome's `--remote-debugging-pipe`.

import { type ChildProcess, type SpawnOptions, spawn } from "node:child_process";
import type { Readable, Writable } from "node:stream";
import { HienaError } from "../errors.ts";

/** One CDP event with its session (tab) when scoped to an attached target. */
export interface CdpEvent {
	method: string;
	params: Record<string, unknown>;
	sessionId: string | undefined;
}

interface PendingCommand {
	resolve: (result: Record<string, unknown>) => void;
	reject: (error: Error) => void;
	timer: NodeJS.Timeout;
}

/** A live CDP connection over the Chrome debugging pipe (fd 3 write, fd 4 read). */
export class CdpConnection {
	private readonly child: ChildProcess;
	private readonly input: Writable;
	private readonly output: Readable;
	private readonly pending = new Map<number, PendingCommand>();
	private readonly eventListeners = new Set<(event: CdpEvent) => void>();
	private readonly exitListeners = new Set<(reason: string) => void>();
	private readonly stderrChunks: string[] = [];
	private nextId = 1;
	private buffer: Buffer = Buffer.alloc(0);
	private closed = false;
	private closeReason = "";

	private constructor(child: ChildProcess, input: Writable, output: Readable) {
		this.child = child;
		this.input = input;
		this.output = output;
		this.output.on("data", (chunk: Buffer) => this.onData(chunk));
		this.output.on("close", () => this.markClosed("CDP pipe closed"));
		this.output.on("error", (error: Error) => this.markClosed(`CDP pipe error: ${error.message}`));
		this.input.on("error", (error: Error) => this.markClosed(`CDP input error: ${error.message}`));
		const stderr = child.stderr;
		if (stderr !== null) {
			stderr.on("data", (chunk: Buffer) => {
				this.stderrChunks.push(chunk.toString("utf8"));
				if (this.stderrChunks.length > 20) this.stderrChunks.shift();
			});
		}
		child.on("error", (error) => this.markClosed(`Chrome spawn error: ${error.message}`));
		child.on("exit", (code, signal) => {
			const stderrTail = this.stderrChunks.join("").trim().split("\n").slice(-3).join(" | ");
			const reason = `Chrome exited (code ${code ?? "null"}, signal ${signal ?? "null"})${stderrTail === "" ? "" : `: ${stderrTail}`}`;
			this.markClosed(reason);
		});
	}

	/** Spawns Chrome with the debugging pipe and returns a connection to it. */
	static spawn(
		executable: string,
		args: string[],
		options: { env?: NodeJS.ProcessEnv; cwd?: string } = {},
	): CdpConnection {
		const spawnOptions: SpawnOptions = {
			stdio: ["ignore", "ignore", "pipe", "pipe", "pipe"],
			env: options.env ?? process.env,
			...(options.cwd === undefined ? {} : { cwd: options.cwd }),
		};
		const child = spawn(executable, args, spawnOptions);
		const input = child.stdio[3];
		const output = child.stdio[4];
		if (input === null || output === null || input === undefined || output === undefined) {
			child.kill("SIGKILL");
			throw new HienaError("browser_unavailable", "Failed to open Chrome debugging pipe");
		}
		// Node creates sockets for extra `pipe` stdio entries; casts are justified by the spawn options above.
		return new CdpConnection(child, input as Writable, output as Readable);
	}

	/** True once the pipe or Chrome process is gone. */
	get isClosed(): boolean {
		return this.closed;
	}

	/** Reason the connection closed, for error messages. */
	get closedReason(): string {
		return this.closeReason;
	}

	/** Sends a CDP command and resolves with its result object. */
	send(
		method: string,
		params: Record<string, unknown> = {},
		sessionId?: string,
		timeoutMs = 30000,
	): Promise<Record<string, unknown>> {
		if (this.closed)
			return Promise.reject(new HienaError("browser_unavailable", this.closeReason || "CDP connection closed"));
		const id = this.nextId++;
		const message: Record<string, unknown> = { id, method, params };
		if (sessionId !== undefined) message.sessionId = sessionId;
		return new Promise<Record<string, unknown>>((resolve, reject) => {
			const timer = setTimeout(() => {
				this.pending.delete(id);
				reject(new HienaError("browser_unavailable", `CDP command timed out: ${method}`));
			}, timeoutMs);
			this.pending.set(id, { resolve, reject, timer });
			this.input.write(`${JSON.stringify(message)}\0`);
		});
	}

	/** Subscribes to CDP events; returns an unsubscribe function. */
	onEvent(listener: (event: CdpEvent) => void): () => void {
		this.eventListeners.add(listener);
		return () => this.eventListeners.delete(listener);
	}

	/** Subscribes to connection close; returns an unsubscribe function. */
	onExit(listener: (reason: string) => void): () => void {
		if (this.closed) {
			listener(this.closeReason);
			return () => {};
		}
		this.exitListeners.add(listener);
		return () => this.exitListeners.delete(listener);
	}

	/** Terminates Chrome and closes the pipe. */
	async close(): Promise<void> {
		if (this.closed && this.child.exitCode !== null) return;
		try {
			if (this.child.exitCode === null) this.child.kill("SIGTERM");
		} catch {
			// already gone
		}
		await new Promise<void>((resolve) => {
			if (this.child.exitCode !== null) {
				resolve();
				return;
			}
			const timer = setTimeout(() => {
				try {
					if (this.child.exitCode === null) this.child.kill("SIGKILL");
				} catch {
					// ignore
				}
				resolve();
			}, 2000);
			this.child.once("exit", () => {
				clearTimeout(timer);
				resolve();
			});
		});
		this.markClosed("Chrome stopped");
	}

	private onData(chunk: Buffer): void {
		this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
		for (;;) {
			const terminator = this.buffer.indexOf(0);
			if (terminator === -1) break;
			const frame = this.buffer.subarray(0, terminator).toString("utf8");
			this.buffer = this.buffer.subarray(terminator + 1);
			if (frame.trim() === "") continue;
			this.onFrame(frame);
		}
	}

	private onFrame(frame: string): void {
		let parsed: unknown;
		try {
			parsed = JSON.parse(frame);
		} catch {
			return;
		}
		if (typeof parsed !== "object" || parsed === null) return;
		const message = parsed as Record<string, unknown>;
		const id = message.id;
		if (typeof id === "number") {
			const pending = this.pending.get(id);
			if (pending === undefined) return;
			this.pending.delete(id);
			clearTimeout(pending.timer);
			const error = message.error;
			if (error !== undefined && error !== null && typeof error === "object") {
				const code = (error as { code?: unknown }).code;
				const text = (error as { message?: unknown }).message;
				pending.reject(
					new HienaError(
						"browser_unavailable",
						`CDP error${typeof code === "number" ? ` ${code}` : ""}: ${String(text ?? "unknown")}`,
					),
				);
				return;
			}
			const result = message.result;
			pending.resolve(typeof result === "object" && result !== null ? (result as Record<string, unknown>) : {});
			return;
		}
		const method = message.method;
		if (typeof method !== "string") return;
		const params =
			typeof message.params === "object" && message.params !== null
				? (message.params as Record<string, unknown>)
				: {};
		const sessionId = typeof message.sessionId === "string" ? message.sessionId : undefined;
		const event: CdpEvent = { method, params, sessionId };
		for (const listener of [...this.eventListeners]) {
			try {
				listener(event);
			} catch {
				// Event listener failures must not break the CDP pipe.
			}
		}
	}

	private markClosed(reason: string): void {
		if (this.closed) return;
		this.closed = true;
		this.closeReason = reason;
		for (const pending of this.pending.values()) {
			clearTimeout(pending.timer);
			pending.reject(new HienaError("browser_unavailable", reason));
		}
		this.pending.clear();
		for (const listener of [...this.exitListeners]) {
			try {
				listener(reason);
			} catch {
				// ignore
			}
		}
	}
}
