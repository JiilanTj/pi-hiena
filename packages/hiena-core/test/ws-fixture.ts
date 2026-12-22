// Minimal WebSocket echo server for browser/proxy capture tests.

import { createHash } from "node:crypto";
import { createServer, type IncomingMessage, type Server } from "node:http";
import type { Duplex } from "node:stream";

const WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export interface WsFixture {
	server: Server;
	port: number;
	upgrades: Array<{ url: string | undefined; headers: Record<string, string | string[] | undefined> }>;
	close(): Promise<void>;
}

function encodeFrame(opcode: number, payloadInput: Uint8Array): Uint8Array {
	const payload = Buffer.from(payloadInput);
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
	return Buffer.concat([header, payload]);
}

interface ParsedFrame {
	opcode: number;
	payload: Buffer;
}

function tryParseFrames(buffer: Buffer): { frames: ParsedFrame[]; rest: Buffer } {
	const frames: ParsedFrame[] = [];
	let offset = 0;
	for (;;) {
		if (buffer.length - offset < 2) break;
		const first = buffer[offset] as number;
		const second = buffer[offset + 1] as number;
		const opcode = first & 0x0f;
		const masked = (second & 0x80) !== 0;
		let length = second & 0x7f;
		let headerEnd = offset + 2;
		if (length === 126) {
			if (buffer.length - offset < 4) break;
			length = buffer.readUInt16BE(offset + 2);
			headerEnd = offset + 4;
		} else if (length === 127) {
			if (buffer.length - offset < 10) break;
			length = Number(buffer.readBigUInt64BE(offset + 2));
			headerEnd = offset + 10;
		}
		const maskEnd = headerEnd + (masked ? 4 : 0);
		if (buffer.length - offset < maskEnd - offset + length) break;
		let payload = buffer.subarray(maskEnd, maskEnd + length);
		if (masked) {
			const mask = buffer.subarray(headerEnd, maskEnd);
			const unmasked = Buffer.alloc(length);
			for (let index = 0; index < length; index++) {
				unmasked[index] = (payload[index] as number) ^ (mask[index % 4] as number);
			}
			payload = unmasked;
		}
		frames.push({ opcode, payload: Buffer.from(payload) });
		offset = maskEnd + length;
	}
	return { frames, rest: buffer.subarray(offset) };
}

/** Starts an HTTP server that upgrades WebSocket requests and echoes text/binary frames with an "echo: " prefix. */
export async function startWsFixture(): Promise<WsFixture> {
	const upgrades: WsFixture["upgrades"] = [];
	const sockets = new Set<Duplex>();
	const server = createServer((_req, res) => {
		res.writeHead(404);
		res.end();
	});
	server.on("upgrade", (req: IncomingMessage, socket: Duplex, _head: Buffer) => {
		sockets.add(socket);
		socket.on("close", () => sockets.delete(socket));
		upgrades.push({ url: req.url, headers: req.headers });
		const key = req.headers["sec-websocket-key"];
		if (typeof key !== "string") {
			socket.destroy();
			return;
		}
		const accept = createHash("sha1").update(`${key}${WS_GUID}`).digest("base64");
		socket.write(
			`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
		);
		let buffer: Buffer = Buffer.alloc(0);
		socket.on("data", (chunk: Buffer) => {
			buffer = Buffer.concat([buffer, chunk]);
			const parsed = tryParseFrames(buffer);
			buffer = parsed.rest;
			for (const frame of parsed.frames) {
				if (frame.opcode === 1) {
					const text = frame.payload.toString("utf8");
					socket.write(encodeFrame(1, Buffer.from(`echo: ${text}`, "utf8")));
				} else if (frame.opcode === 2) {
					const echoed = Buffer.concat([Buffer.from("echo:", "utf8"), frame.payload]);
					socket.write(encodeFrame(2, echoed));
				} else if (frame.opcode === 8) {
					socket.write(encodeFrame(8, Buffer.alloc(0)));
					socket.end();
				}
			}
		});
		socket.on("error", () => {
			// client closed
		});
	});
	await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
	const address = server.address();
	if (address === null || typeof address === "string") throw new Error("ws fixture has no port");
	return {
		server,
		port: address.port,
		upgrades,
		close: async () => {
			for (const socket of sockets) socket.destroy();
			sockets.clear();
			await new Promise<void>((resolve) => server.close(() => resolve()));
		},
	};
}
