// Minimal RFC 6455 WebSocket client for tests (masked client frames, masked-free server frame parsing).

import { randomBytes } from "node:crypto";
import { connect, type Socket } from "node:net";

interface Frame {
	final: boolean;
	opcode: number;
	payload: Buffer;
}

export class TestWsClient {
	private readonly socket: Socket;
	private buffer: Buffer = Buffer.alloc(0);
	private readonly handlers: Array<(value: unknown) => void> = [];
	private readonly closeHandlers: Array<() => void> = [];
	private closed = false;
	private fragmentOpcode: number | null = null;
	private fragments: Buffer[] = [];

	private constructor(socket: Socket, initial: Buffer) {
		this.socket = socket;
		if (initial.length > 0) this.onData(initial);
		socket.on("data", (chunk: Buffer) => this.onData(chunk));
		socket.on("close", () => this.emitClose());
		socket.on("error", () => this.emitClose());
	}

	static async connect(urlString: string): Promise<TestWsClient> {
		const url = new URL(urlString);
		const socket = connect(Number(url.port), url.hostname);
		await new Promise<void>((resolve, reject) => {
			socket.once("connect", () => resolve());
			socket.once("error", (error) => reject(error));
		});
		const key = randomBytes(16).toString("base64");
		const path = `${url.pathname}${url.search}`;
		socket.write(
			`GET ${path} HTTP/1.1\r\nHost: ${url.host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n\r\n`,
		);
		return await new Promise<TestWsClient>((resolve, reject) => {
			let header = Buffer.alloc(0);
			const onData = (chunk: Buffer) => {
				header = Buffer.concat([header, chunk]);
				const end = header.indexOf("\r\n\r\n");
				if (end === -1) return;
				socket.off("data", onData);
				const response = header.subarray(0, end).toString("utf8");
				if (!response.startsWith("HTTP/1.1 101")) {
					socket.destroy();
					reject(new Error(`WebSocket upgrade failed: ${response.split("\r\n")[0]}`));
					return;
				}
				const rest = header.subarray(end + 4);
				resolve(new TestWsClient(socket, rest));
			};
			socket.on("data", onData);
			socket.once("error", reject);
		});
	}

	onMessage(handler: (value: unknown) => void): void {
		this.handlers.push(handler);
	}

	onClose(handler: () => void): void {
		if (this.closed) handler();
		else this.closeHandlers.push(handler);
	}

	sendJson(value: unknown): void {
		this.sendFrame(0x1, Buffer.from(JSON.stringify(value), "utf8"));
	}

	close(): void {
		if (this.closed) return;
		try {
			this.sendFrame(0x8, Buffer.alloc(0));
		} catch {
			// ignore
		}
		this.socket.end();
		this.emitClose();
	}

	private emitClose(): void {
		if (this.closed) return;
		this.closed = true;
		for (const handler of [...this.closeHandlers]) handler();
		this.closeHandlers.length = 0;
		this.socket.destroy();
	}

	private onData(chunk: Buffer): void {
		if (this.closed) return;
		this.buffer = this.buffer.length === 0 ? chunk : Buffer.concat([this.buffer, chunk]);
		for (;;) {
			const frame = this.parseFrame();
			if (frame === null) break;
			if (frame.opcode === 0x8) {
				this.emitClose();
				break;
			}
			if (frame.opcode === 0x9) {
				this.sendFrame(0xa, frame.payload);
				continue;
			}
			if (frame.opcode === 0x0 && this.fragmentOpcode !== null) {
				this.fragments.push(frame.payload);
				if (frame.final) this.finishMessage();
				continue;
			}
			if (frame.opcode === 0x1 || frame.opcode === 0x2) {
				this.fragmentOpcode = frame.opcode;
				this.fragments = [frame.payload];
				if (frame.final) this.finishMessage();
			}
		}
	}

	private finishMessage(): void {
		const opcode = this.fragmentOpcode;
		const fragments = this.fragments;
		this.fragmentOpcode = null;
		this.fragments = [];
		if (opcode !== 0x1) return;
		let parsed: unknown;
		try {
			parsed = JSON.parse(Buffer.concat(fragments).toString("utf8"));
		} catch {
			return;
		}
		for (const handler of [...this.handlers]) handler(parsed);
	}

	private parseFrame(): Frame | null {
		const buffer = this.buffer;
		if (buffer.length < 2) return null;
		const first = buffer[0] as number;
		const second = buffer[1] as number;
		const final = (first & 0x80) !== 0;
		const opcode = first & 0x0f;
		const masked = (second & 0x80) !== 0;
		let length = second & 0x7f;
		let offset = 2;
		if (length === 126) {
			if (buffer.length < offset + 2) return null;
			length = buffer.readUInt16BE(offset);
			offset += 2;
		} else if (length === 127) {
			if (buffer.length < offset + 8) return null;
			length = Number(buffer.readBigUInt64BE(offset));
			offset += 8;
		}
		let mask: Buffer | null = null;
		if (masked) {
			if (buffer.length < offset + 4) return null;
			mask = buffer.subarray(offset, offset + 4);
			offset += 4;
		}
		if (buffer.length < offset + length) return null;
		const payload = Buffer.alloc(length);
		const source = buffer.subarray(offset, offset + length);
		for (let index = 0; index < length; index++) {
			const byte = source[index] as number;
			payload[index] = mask === null ? byte : byte ^ (mask[index % 4] as number);
		}
		this.buffer = buffer.subarray(offset + length);
		return { final, opcode, payload };
	}

	private sendFrame(opcode: number, payload: Buffer): void {
		const length = payload.length;
		const mask = randomBytes(4);
		let header: Buffer;
		if (length < 126) {
			header = Buffer.from([0x80 | opcode, 0x80 | length]);
		} else if (length < 65536) {
			header = Buffer.alloc(4);
			header[0] = 0x80 | opcode;
			header[1] = 0x80 | 126;
			header.writeUInt16BE(length, 2);
		} else {
			header = Buffer.alloc(10);
			header[0] = 0x80 | opcode;
			header[1] = 0x80 | 127;
			header.writeBigUInt64BE(BigInt(length), 2);
		}
		const masked = Buffer.alloc(length);
		for (let index = 0; index < length; index++) {
			masked[index] = (payload[index] as number) ^ (mask[index % 4] as number);
		}
		this.socket.write(Buffer.concat([header, mask, masked]));
	}
}
