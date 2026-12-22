// Service client: calls tools over the unix socket, with cancellation and best-effort auto-start.

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { connect, type Socket } from "node:net";
import { fileURLToPath } from "node:url";
import { HienaError } from "../errors.ts";
import { type HienaPaths, resolveHienaPaths } from "../paths.ts";
import type { JsonValue } from "../store/types.ts";
import { type ClientFrame, parseServerFrame, type ToolContent, type ToolErrorPayload } from "./protocol.ts";

/** Outcome of a service tool call. */
export type ServiceToolOutcome =
	| { ok: true; content: ToolContent[]; details: JsonValue }
	| { ok: false; error: ToolErrorPayload };

/** Options for calling a tool through the service. */
export interface ServiceCallOptions {
	paths?: HienaPaths;
	signal?: AbortSignal;
	sessionId?: string;
	toolCallId?: string;
	autoStart?: boolean;
	timeoutMs?: number;
}

/** Options for control actions. */
export interface ControlOptions {
	paths?: HienaPaths;
	signal?: AbortSignal;
	autoStart?: boolean;
	timeoutMs?: number;
	args?: unknown;
}

/** Calls one model tool on the Hiena service. */
export async function callServiceTool(
	tool: string,
	args: unknown,
	options: ServiceCallOptions = {},
): Promise<ServiceToolOutcome> {
	const paths = options.paths ?? resolveHienaPaths();
	const id = randomUUID();
	const frame: ClientFrame = {
		kind: "tool",
		id,
		tool,
		args,
		...(options.sessionId === undefined ? {} : { sessionId: options.sessionId }),
		...(options.toolCallId === undefined ? {} : { toolCallId: options.toolCallId }),
	};
	try {
		const response = await exchangeFrame(paths, frame, options);
		if (response.kind !== "result") throw new HienaError("internal", "Unexpected service frame");
		if (response.ok) return { ok: true, content: response.content, details: response.details };
		return { ok: false, error: response.error };
	} catch (error) {
		if (error instanceof HienaError) return { ok: false, error: errorPayload(error) };
		throw error;
	}
}

/** Runs a control action (user CLI actions) on the service. */
export async function controlService(action: string, options: ControlOptions = {}): Promise<JsonValue> {
	const paths = options.paths ?? resolveHienaPaths();
	const id = randomUUID();
	const frame: ClientFrame = {
		kind: "control",
		id,
		action,
		...(options.args === undefined ? {} : { args: options.args }),
	};
	const response = await exchangeFrame(paths, frame, options);
	if (response.kind !== "control_result") throw new HienaError("internal", "Unexpected service frame");
	if (response.ok) return response.result;
	throw new HienaError(response.error.code, response.error.message, response.error.details);
}

function errorPayload(error: HienaError): ToolErrorPayload {
	return {
		code: error.code,
		message: error.message,
		...(error.details === undefined ? {} : { details: error.details }),
	};
}

async function exchangeFrame(
	paths: HienaPaths,
	frame: ClientFrame,
	options: { signal?: AbortSignal; autoStart?: boolean; timeoutMs?: number },
): Promise<ReturnType<typeof parseServerFrame> & object> {
	if (frame.kind === "cancel") throw new HienaError("internal", "Cannot send a bare cancel frame");
	const timeoutMs = options.timeoutMs ?? 10 * 60 * 1000;
	const deadline = Date.now() + timeoutMs;
	const socket = await connectWithRetry(paths, options.autoStart ?? true, deadline);
	const targetId = frame.id;
	const writeFrame = (socket: Socket, value: ClientFrame) => {
		if (!socket.destroyed) socket.write(`${JSON.stringify(value)}\n`);
	};
	try {
		return await new Promise((resolve, reject) => {
			let buffer = "";
			let settled = false;
			const finish = (value: ReturnType<typeof parseServerFrame>, error?: Error) => {
				if (settled) return;
				settled = true;
				clearTimeout(timer);
				options.signal?.removeEventListener("abort", onAbort);
				socket.destroy();
				if (error !== undefined) reject(error);
				else if (value !== null) resolve(value);
				else reject(new HienaError("internal", "Invalid response frame from service"));
			};
			const onAbort = () => {
				writeFrame(socket, { kind: "cancel", targetId });
				finish(null, abortError());
			};
			const timer = setTimeout(() => {
				finish(null, new HienaError("service_unavailable", "Timed out waiting for the Hiena service"));
			}, timeoutMs);
			socket.setEncoding("utf8");
			socket.on("data", (chunk: string) => {
				buffer += chunk;
				for (;;) {
					const newline = buffer.indexOf("\n");
					if (newline === -1) break;
					const line = buffer.slice(0, newline);
					buffer = buffer.slice(newline + 1);
					let parsed: unknown;
					try {
						parsed = JSON.parse(line);
					} catch {
						continue;
					}
					const parsedFrame = parseServerFrame(parsed);
					if (parsedFrame === null) continue;
					const frameId = "id" in parsedFrame ? parsedFrame.id : undefined;
					if (frameId === targetId) finish(parsedFrame);
				}
			});
			socket.on("error", (error) => finish(null, error));
			socket.on("close", () => {
				if (!settled) finish(null, new HienaError("service_unavailable", "Hiena service closed the connection"));
			});
			if (options.signal !== undefined) {
				if (options.signal.aborted) {
					onAbort();
					return;
				}
				options.signal.addEventListener("abort", onAbort, { once: true });
			}
			writeFrame(socket, frame);
		});
	} finally {
		if (!socket.destroyed) socket.destroy();
	}
}

async function connectWithRetry(paths: HienaPaths, autoStart: boolean, deadline: number): Promise<Socket> {
	const first = await tryConnect(paths.socketFile);
	if (first !== null) return first;
	if (!autoStart) {
		throw new HienaError("service_unavailable", "Hiena service is not running. Start it with `hiena service`.");
	}
	spawnDaemonDetached(paths);
	const retryDeadline = Math.min(deadline, Date.now() + 4000);
	for (;;) {
		const socket = await tryConnect(paths.socketFile);
		if (socket !== null) return socket;
		if (Date.now() >= retryDeadline) {
			throw new HienaError("service_unavailable", "Hiena service is not running and could not be started.");
		}
		await sleep(50);
	}
}

function tryConnect(socketFile: string): Promise<Socket | null> {
	return new Promise((resolve) => {
		const socket = connect(socketFile);
		let settled = false;
		const finish = (value: Socket | null) => {
			if (settled) return;
			settled = true;
			clearTimeout(timer);
			socket.off("connect", onConnect);
			socket.off("error", onError);
			if (value === null) socket.destroy();
			resolve(value);
		};
		const onConnect = () => finish(socket);
		const onError = () => finish(null);
		const timer = setTimeout(() => finish(null), 1000);
		socket.once("connect", onConnect);
		socket.once("error", onError);
	});
}

function spawnDaemonDetached(paths: HienaPaths): void {
	const source = import.meta.url.endsWith(".ts");
	const daemonUrl = new URL(source ? "./daemon.ts" : "./daemon.js", import.meta.url);
	const child = spawn(process.execPath, [fileURLToPath(daemonUrl)], {
		detached: true,
		stdio: "ignore",
		env: { ...process.env, HIENA_HOME: paths.home },
	});
	child.unref();
}

function abortError(): Error {
	const error = new Error("Aborted");
	error.name = "AbortError";
	return error;
}

function sleep(ms: number): Promise<void> {
	return new Promise((resolve) => setTimeout(resolve, ms));
}
