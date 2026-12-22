// Minimal RFC 6455 WebSocket server connection handling for loopback extension bridges (no external dependency).

import { createHash } from "node:crypto";
import type { IncomingMessage, Server } from "node:http";
import type { Duplex } from "node:stream";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_MESSAGE_BYTES = 64 * 1024 * 1024;

/** One accepted WebSocket connection carrying JSON text messages. */
export interface WsServerConnection {
	sendJson(value: unknown): void;
	onJson(handler: (value: unknown) => void): void;
	onClose(handler: () => void): void;
	close(): void;
}

class WsConnection implements WsServerConnection {
	private readonly socket: Duplex;
	private buffer: Buffer = Buffer.alloc(0);
	private readonly jsonHandlers: Array<(value: unknown) => void> = [];
	private readonly closeHandlers: Array<() => void> = [];
	private fragments: Buffer[] = [];
	private fragmentOpcode: number | null = null;
	private closed = false;

	constructor(socket: Duplex) {
		this.socket = socket;
		socket.on("data", (chunk: Buffer) => this.onData(chunk));
		socket.on("close", () => this.emitClose());
		socket.on("error", () => this.emitClose());
	}

	sendJson(value: unknown): void {
		if (this.closed) return;
		this.sendFrame(0x1, Buffer.from(JSON.stringify(value), "utf8"));
	}

	onJson(handler: (value: unknown) => void): void {
		this.jsonHandlers.push(handler);
	}

	onClose(handler: () => void): void {
		if (this.closed) handler();
		else this.closeHandlers.push(handler);
	}

	close(): void {
		if (this.closed) return;
		try {
			this.sendFrame(0x8, Buffer.alloc(0));
		} catch {
			// socket already gone
		}
		this.socket.end();
		this.emitClose();
	}

	private emitClose(): void {
		if (this.closed) return;
		this.closed = true;
		for (const handler of [...this.closeHandlers]) handler();
		this.closeHandlers.length = 0;
		this.jsonHandlers.length = 0;
		this.socket.destroy();
	}

	private onData(chunk: Buffer): void {
		if (this.closed) return;
		this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
		for (;;) {
			const frame = this.parseFrame();
			if (frame === null) break;
			if (frame === "close") break;
			if (frame === "error") {
				this.close();
				break;
			}
			if (frame.opcode === 0x8) {
				this.close();
				break;
			}
			if (frame.opcode === 0x9) {
				this.sendFrame(0xa, frame.payload);
				continue;
			}
			if (frame.opcode === 0xa) continue;
			if (frame.opcode === 0x0 && this.fragmentOpcode !== null) {
				this.fragments.push(frame.payload);
				if (frame.final) this.finishMessage();
				continue;
			}
			if (frame.opcode === 0x1 || frame.opcode === 0x2) {
				if (frame.final) {
					this.fragmentOpcode = frame.opcode;
					this.fragments = [frame.payload];
					this.finishMessage();
				} else {
					this.fragmentOpcode = frame.opcode;
					this.fragments = [frame.payload];
				}
			}
		}
	}

	private finishMessage(): void {
		const opcode = this.fragmentOpcode;
		const fragments = this.fragments;
		this.fragmentOpcode = null;
		this.fragments = [];
		if (opcode !== 0x1) return;
		const text = Buffer.concat(fragments).toString("utf8");
		let parsed: unknown;
		try {
			parsed = JSON.parse(text);
		} catch {
			return;
		}
		for (const handler of [...this.jsonHandlers]) handler(parsed);
	}

	private parseFrame(): { final: boolean; opcode: number; payload: Buffer } | "close" | "error" | null {
		if (this.buffer.length < 2) return null;
		const first = this.buffer[0] as number;
		const second = this.buffer[1] as number;
		const final = (first & 0x80) !== 0;
		const opcode = first & 0x0f;
		const masked = (second & 0x80) !== 0;
		let length = second & 0x7f;
		let offset = 2;
		if (length === 126) {
			if (this.buffer.length < offset + 2) return null;
			length = this.buffer.readUInt16BE(offset);
			offset += 2;
		} else if (length === 127) {
			if (this.buffer.length < offset + 8) return null;
			const big = this.buffer.readBigUInt64BE(offset);
			offset += 8;
			if (big > BigInt(MAX_MESSAGE_BYTES)) return "error";
			length = Number(big);
		}
		if (length > MAX_MESSAGE_BYTES) return "error";
		if (!masked) return "error";
		if (this.buffer.length < offset + 4 + length) return null;
		const mask = this.buffer.subarray(offset, offset + 4);
		offset += 4;
		const payload = Buffer.alloc(length);
		const source = this.buffer.subarray(offset, offset + length);
		for (let index = 0; index < length; index++) {
			payload[index] = (source[index] as number) ^ (mask[index % 4] as number);
		}
		this.buffer = this.buffer.subarray(offset + length);
		return { final, opcode, payload };
	}

	private sendFrame(opcode: number, payload: Buffer): void {
		const length = payload.length;
		let header: Buffer;
		if (length < 126) {
			header = Buffer.from([0x80 | opcode, length]);
		} else if (length < 65536) {
			header = Buffer.alloc(4);
			header[0] = 0x80 | opcode;
			header[1] = 126;
			header.writeUInt16BE(length, 2);
		} else {
			header = Buffer.alloc(10);
			header[0] = 0x80 | opcode;
			header[1] = 127;
			header.writeBigUInt64BE(BigInt(length), 2);
		}
		this.socket.write(Buffer.concat([header, payload]));
	}
}

/** Attaches a WebSocket upgrade handler for one path on an HTTP server. */
export function acceptWebSocketUpgrade(
	server: Server,
	path: string,
	onConnection: (connection: WsServerConnection) => void,
): void {
	server.on("upgrade", (req: IncomingMessage, socket: Duplex, _head: Buffer) => {
		let url: URL;
		try {
			url = new URL(req.url ?? "/", "http://127.0.0.1");
		} catch {
			socket.destroy();
			return;
		}
		if (url.pathname !== path) {
			socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
			socket.destroy();
			return;
		}
		const key = req.headers["sec-websocket-key"];
		if (typeof key !== "string" || req.headers.upgrade?.toLowerCase() !== "websocket") {
			socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\r\n");
			socket.destroy();
			return;
		}
		const accept = createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
		socket.write(
			`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
		);
		onConnection(new WsConnection(socket));
	});
}
