// Content-addressed artifact store for raw bodies, screenshots, and other captured bytes.

import { createHash } from "node:crypto";
import { chmodSync, existsSync, promises as fs, mkdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { HienaError } from "../errors.ts";
import { ensureDirectory0700 } from "../paths.ts";

const ARTIFACT_HASH_PATTERN = /^sha256:[0-9a-f]{64}$/;

/** Computes the `sha256:` artifact reference for bytes. */
export function artifactHash(bytes: Buffer): string {
	return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

/** `sha256:<hex>` without the prefix. */
export function artifactHex(hash: string): string {
	if (!ARTIFACT_HASH_PATTERN.test(hash)) throw new HienaError("invalid_arguments", `Invalid artifact hash: ${hash}`);
	return hash.slice("sha256:".length);
}

/** Stores and reads content-addressed blobs under one engagement's artifacts directory. */
export class ArtifactStore {
	readonly directory: string;

	constructor(directory: string) {
		this.directory = directory;
	}

	/** Path of an artifact; validates the hash format. */
	pathFor(hash: string): string {
		const hex = artifactHex(hash);
		return join(this.directory, hex.slice(0, 2), hex.slice(2, 4), hex);
	}

	/** Writes bytes atomically if not already stored; returns the hash and stored size. */
	async store(
		bytes: Buffer,
		mime: string | null = null,
	): Promise<{ hash: string; size: number; mime: string | null }> {
		const hash = artifactHash(bytes);
		const file = this.pathFor(hash);
		if (!existsSync(file)) {
			ensureDirectory0700(this.directory);
			const subdir = dirname(file);
			mkdirSync(subdir, { recursive: true, mode: 0o700 });
			chmodSync(subdir, 0o700);
			const temp = `${file}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(16).slice(2)}`;
			writeFileSync(temp, bytes, { mode: 0o600 });
			renameSync(temp, file);
			chmodSync(file, 0o600);
		}
		return { hash, size: bytes.length, mime };
	}

	/** Reads an artifact, returning null when the file is missing. */
	async read(hash: string): Promise<Buffer | null> {
		const file = this.pathFor(hash);
		try {
			return await fs.readFile(file);
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "ENOENT") return null;
			throw error;
		}
	}

	/** Reads at most `maxBytes` from an artifact; returns null when the file is missing. */
	async readPrefix(hash: string, maxBytes: number): Promise<{ bytes: Buffer; truncated: boolean } | null> {
		const file = this.pathFor(hash);
		let handle: Awaited<ReturnType<typeof fs.open>>;
		try {
			handle = await fs.open(file, "r");
		} catch (error) {
			if ((error as NodeJS.ErrnoException).code === "ENOENT") return null;
			throw error;
		}
		try {
			const stats = await handle.stat();
			const size = Math.min(stats.size, Math.max(0, Math.floor(maxBytes)));
			const buffer = Buffer.allocUnsafe(size);
			let offset = 0;
			while (offset < size) {
				const read = await handle.read(buffer, offset, size - offset, offset);
				if (read.bytesRead === 0) break;
				offset += read.bytesRead;
			}
			return {
				bytes: offset === size ? buffer : buffer.subarray(0, offset),
				truncated: stats.size > size || offset < size,
			};
		} finally {
			await handle.close();
		}
	}

	/** Reads an artifact synchronously (used by sync store paths and tests). */
	readSync(hash: string): Buffer | null {
		const file = this.pathFor(hash);
		if (!existsSync(file)) return null;
		return readFileSync(file);
	}

	/** Removes an artifact file if present; returns whether a file was deleted. */
	async remove(hash: string): Promise<boolean> {
		const file = this.pathFor(hash);
		try {
			await fs.unlink(file);
			return true;
		} catch (error) {
			const code = (error as NodeJS.ErrnoException).code;
			if (code === "ENOENT") return false;
			throw error;
		}
	}
}
