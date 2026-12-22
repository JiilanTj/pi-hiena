// Unix-socket service server: NDJSON frames, cancellation, control actions, singleton lock.

import { chmodSync, existsSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import { HienaError, toHienaError } from "../errors.ts";
import { ensureHienaHome, type HienaPaths } from "../paths.ts";
import { parseClientFrame, type ServerFrame, type ToolErrorPayload } from "./protocol.ts";
import type { HienaService } from "./service.ts";

/** Running service server handle. */
export interface ServiceServer {
	paths: HienaPaths;
	close(): Promise<void>;
}

/** Starts the Hiena service on the unix socket. Throws when another service holds the lock. */
export async function startServiceServer(
	service: HienaService,
	paths: HienaPaths = service.paths,
): Promise<ServiceServer> {
	ensureHienaHome(paths);
	acquireServiceLock(paths);
	const connections = new Set<Socket>();
	const controllers = new Set<AbortController>();
	let closed = false;

	if (existsSync(paths.socketFile)) {
		try {
			unlinkSync(paths.socketFile);
		} catch {
			// listen() reports the real error
		}
	}

	const server: Server = createServer((socket) => {
		connections.add(socket);
		const pending = new Map<string, AbortController>();
		let buffer = "";
		socket.setEncoding("utf8");
		const write = (frame: ServerFrame) => {
			if (socket.destroyed) return;
			try {
				socket.write(`${JSON.stringify(frame)}\n`);
			} catch {
				// socket closed mid-write; cleanup happens on close
			}
		};
		const sendError = (id: string, error: HienaError, kind: "result" | "control_result") => {
			const payload: ToolErrorPayload = {
				code: error.code,
				message: error.message,
				...(error.details === undefined ? {} : { details: error.details }),
			};
			if (kind === "result") write({ kind: "result", id, ok: false, error: payload });
			else write({ kind: "control_result", id, ok: false, error: payload });
		};
		const handleLine = (line: string) => {
			const trimmed = line.trim();
			if (trimmed === "") return;
			let parsed: unknown;
			try {
				parsed = JSON.parse(trimmed);
			} catch {
				return;
			}
			const frame = parseClientFrame(parsed);
			if (frame === null) return;
			if (frame.kind === "cancel") {
				pending.get(frame.targetId)?.abort();
				return;
			}
			if (frame.kind === "tool") {
				const controller = new AbortController();
				pending.set(frame.id, controller);
				controllers.add(controller);
				void service
					.dispatchTool(frame.tool, frame.args, {
						...(frame.sessionId === undefined ? {} : { sessionId: frame.sessionId }),
						...(frame.toolCallId === undefined ? {} : { toolCallId: frame.toolCallId }),
						signal: controller.signal,
					})
					.then((result) => {
						write({ kind: "result", id: frame.id, ok: true, content: result.content, details: result.details });
					})
					.catch((error: unknown) => {
						sendError(frame.id, toHienaError(error), "result");
					})
					.finally(() => {
						pending.delete(frame.id);
						controllers.delete(controller);
					});
				return;
			}
			const controller = new AbortController();
			controllers.add(controller);
			void service
				.handleControl(frame.action, frame.args)
				.then((result) => {
					write({ kind: "control_result", id: frame.id, ok: true, result });
				})
				.catch((error: unknown) => {
					sendError(frame.id, toHienaError(error), "control_result");
				})
				.finally(() => {
					controllers.delete(controller);
				});
		};
		socket.on("data", (chunk: string) => {
			buffer += chunk;
			for (;;) {
				const newline = buffer.indexOf("\n");
				if (newline === -1) break;
				const line = buffer.slice(0, newline);
				buffer = buffer.slice(newline + 1);
				handleLine(line);
			}
			if (buffer.length > 16 * 1024 * 1024) {
				buffer = "";
				socket.destroy();
			}
		});
		socket.on("error", () => {
			// connection errors are expected when clients cancel or close
		});
		socket.on("close", () => {
			connections.delete(socket);
			for (const controller of pending.values()) controller.abort();
			pending.clear();
		});
	});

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
		server.listen(paths.socketFile);
	});
	try {
		chmodSync(paths.socketFile, 0o600);
	} catch (error) {
		server.close();
		throw error;
	}

	const close = async () => {
		if (closed) return;
		closed = true;
		for (const controller of controllers) controller.abort();
		controllers.clear();
		for (const socket of connections) socket.destroy();
		connections.clear();
		await new Promise<void>((resolve) => server.close(() => resolve()));
		await service.close().catch(() => undefined);
		try {
			if (existsSync(paths.socketFile)) unlinkSync(paths.socketFile);
		} catch {
			// ignore
		}
		releaseServiceLock(paths);
	};

	return { paths, close };
}

function acquireServiceLock(paths: HienaPaths): void {
	if (existsSync(paths.lockFile)) {
		let pid: number | null = null;
		try {
			const raw = readFileSync(paths.lockFile, "utf8").trim();
			const parsed = Number(raw);
			if (Number.isInteger(parsed) && parsed > 0) pid = parsed;
		} catch {
			// treat unreadable lock as stale
		}
		if (pid !== null && isProcessAlive(pid)) {
			throw new HienaError("service_unavailable", `Hiena service is already running (pid ${pid})`);
		}
		try {
			unlinkSync(paths.lockFile);
		} catch {
			// ignore
		}
	}
	writeFileSync(paths.lockFile, `${process.pid}\n`, { mode: 0o600 });
	chmodSync(paths.lockFile, 0o600);
}

function releaseServiceLock(paths: HienaPaths): void {
	try {
		if (!existsSync(paths.lockFile)) return;
		const raw = readFileSync(paths.lockFile, "utf8").trim();
		if (Number(raw) === process.pid) unlinkSync(paths.lockFile);
	} catch {
		// ignore
	}
}

function isProcessAlive(pid: number): boolean {
	try {
		process.kill(pid, 0);
		return true;
	} catch (error) {
		const code = (error as NodeJS.ErrnoException).code;
		return code === "EPERM";
	}
}
