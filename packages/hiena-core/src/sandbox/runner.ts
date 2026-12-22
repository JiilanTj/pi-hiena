// Local container sandbox runner for untrusted shell commands: no network, read-only rootfs, scoped workspace.

import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { HienaError } from "../errors.ts";
import { LIMITS } from "../limits.ts";

/** Default image; must already exist locally (the runner never pulls). */
export const DEFAULT_SANDBOX_IMAGE = "alpine:3.20";
const DEFAULT_CONTAINER_RUNTIME = "docker";

export interface SandboxRunOptions {
	command: string;
	/** Host workspace mounted read-write at /work; only this directory is visible to the container. */
	workspaceDir: string;
	timeoutMs: number;
	signal?: AbortSignal;
	/** Overrides the configured runtime/image (tests). */
	runtime?: string;
	image?: string;
}

export interface SandboxRunResult {
	exitCode: number | null;
	timedOut: boolean;
	cancelled: boolean;
	stdout: string;
	stderr: string;
	stdoutTruncated: boolean;
	stderrTruncated: boolean;
	durationMs: number;
	image: string;
	network: "none";
}

/** Injectable sandbox runner; the default spawns the configured container runtime. */
export type SandboxRunner = (options: SandboxRunOptions) => Promise<SandboxRunResult>;

/** Resolves the container runtime command (default `docker`). */
export function sandboxRuntime(): string {
	const value = process.env.HIENA_CONTAINER_RUNTIME?.trim();
	return value === undefined || value === "" ? DEFAULT_CONTAINER_RUNTIME : value;
}

/** Resolves the sandbox image (default `alpine:3.20`). */
export function sandboxImage(): string {
	const value = process.env.HIENA_SANDBOX_IMAGE?.trim();
	return value === undefined || value === "" ? DEFAULT_SANDBOX_IMAGE : value;
}

/** Builds the `docker run` argument vector; exported for tests and review. */
export function buildSandboxArgs(input: {
	image: string;
	workspaceDir: string;
	command: string;
	containerName: string;
	uid?: number;
	gid?: number;
}): string[] {
	const uid = input.uid ?? (typeof process.getuid === "function" ? process.getuid() : undefined);
	const gid = input.gid ?? (typeof process.getgid === "function" ? process.getgid() : undefined);
	const args = [
		"run",
		"--rm",
		"--pull=never",
		"--name",
		input.containerName,
		"--network",
		"none",
		"--read-only",
		"--cap-drop",
		"ALL",
		"--security-opt",
		"no-new-privileges",
		"--pids-limit",
		"128",
		"--memory",
		"256m",
		"--cpus",
		"1",
		"--tmpfs",
		"/tmp:rw,noexec,nosuid,size=64m",
		"--env",
		"HOME=/tmp",
		"--workdir",
		"/work",
		"--mount",
		`type=bind,source=${input.workspaceDir},target=/work`,
	];
	if (uid !== undefined && gid !== undefined) args.push("--user", `${uid}:${gid}`);
	args.push(input.image, "sh", "-lc", input.command);
	return args;
}

interface CapturedStream {
	chunks: Buffer[];
	kept: number;
	total: number;
	truncated: boolean;
}

function createCapture(): CapturedStream {
	return { chunks: [], kept: 0, total: 0, truncated: false };
}

function appendCapture(capture: CapturedStream, chunk: Buffer, maxBytes: number): void {
	capture.total += chunk.length;
	if (capture.kept >= maxBytes) {
		capture.truncated = true;
		return;
	}
	const room = maxBytes - capture.kept;
	const slice = chunk.length > room ? chunk.subarray(0, room) : chunk;
	capture.chunks.push(slice);
	capture.kept += slice.length;
	if (slice.length < chunk.length) capture.truncated = true;
}

function captureText(capture: CapturedStream): string {
	return Buffer.concat(capture.chunks).toString("utf8");
}

/** Runs one command in a fresh network-none container via the configured container runtime. */
export async function runDockerSandbox(options: SandboxRunOptions): Promise<SandboxRunResult> {
	const startedAt = Date.now();
	const runtime = options.runtime ?? sandboxRuntime();
	const image = options.image ?? sandboxImage();
	const containerName = `hiena-sbx-${randomBytes(8).toString("hex")}`;
	if (options.signal?.aborted) {
		return {
			exitCode: null,
			timedOut: false,
			cancelled: true,
			stdout: "",
			stderr: "",
			stdoutTruncated: false,
			stderrTruncated: false,
			durationMs: 0,
			image,
			network: "none",
		};
	}
	const args = buildSandboxArgs({
		image,
		workspaceDir: options.workspaceDir,
		command: options.command,
		containerName,
	});
	const maxBytes = LIMITS.sandboxOutputBytesMax;
	return await new Promise<SandboxRunResult>((resolve, reject) => {
		let settled = false;
		let timedOut = false;
		let cancelled = false;
		let timer: NodeJS.Timeout | undefined;
		const stdoutCapture = createCapture();
		const stderrCapture = createCapture();
		const child = spawn(runtime, args, { stdio: ["ignore", "pipe", "pipe"] });

		const removeAbortListener = () => {
			if (onAbort !== undefined) options.signal?.removeEventListener("abort", onAbort);
		};
		const settle = (result: SandboxRunResult) => {
			if (settled) return;
			settled = true;
			if (timer !== undefined) clearTimeout(timer);
			removeAbortListener();
			resolve(result);
		};
		const fail = (message: string) => {
			if (settled) return;
			settled = true;
			if (timer !== undefined) clearTimeout(timer);
			removeAbortListener();
			reject(new HienaError("sandbox_unavailable", message));
		};
		const stopContainer = () => {
			try {
				const stopper = spawn(runtime, ["rm", "-f", containerName], { stdio: "ignore" });
				stopper.on("error", () => {});
			} catch {
				// best-effort cleanup; Docker Desktop also stops the container on client disconnect in most cases
			}
		};
		const onAbort =
			options.signal === undefined
				? undefined
				: () => {
						if (settled || cancelled || timedOut) return;
						cancelled = true;
						child.kill("SIGKILL");
						stopContainer();
					};

		child.on("error", (error: NodeJS.ErrnoException) => {
			const detail =
				error.code === "ENOENT"
					? `Sandbox runtime not found: ${runtime}`
					: `Sandbox runtime failed: ${error.message}`;
			fail(detail);
		});
		child.stdout.on("data", (chunk: Buffer | string) => {
			appendCapture(stdoutCapture, typeof chunk === "string" ? Buffer.from(chunk) : chunk, maxBytes);
		});
		child.stderr.on("data", (chunk: Buffer | string) => {
			appendCapture(stderrCapture, typeof chunk === "string" ? Buffer.from(chunk) : chunk, maxBytes);
		});
		child.on("close", (code) => {
			if (settled) return;
			const stdout = captureText(stdoutCapture);
			const stderr = captureText(stderrCapture);
			if (!timedOut && !cancelled && code === 125 && isRuntimeUnavailableError(stderr)) {
				fail(`Sandbox unavailable: ${firstLine(stderr)}`);
				return;
			}
			settle({
				exitCode: timedOut || cancelled ? null : code,
				timedOut,
				cancelled,
				stdout,
				stderr,
				stdoutTruncated: stdoutCapture.truncated,
				stderrTruncated: stderrCapture.truncated,
				durationMs: Date.now() - startedAt,
				image,
				network: "none",
			});
		});
		timer = setTimeout(() => {
			if (settled || cancelled) return;
			timedOut = true;
			child.kill("SIGKILL");
			stopContainer();
		}, options.timeoutMs);
		if (options.signal !== undefined && onAbort !== undefined) {
			options.signal.addEventListener("abort", onAbort, { once: true });
			if (options.signal.aborted) onAbort();
		}
	});
}

function isRuntimeUnavailableError(stderr: string): boolean {
	return /cannot connect to the docker daemon|unable to find image|no such image|pull access denied|error during connect|docker daemon is not running|is the docker daemon running/i.test(
		stderr,
	);
}

function firstLine(text: string): string {
	const line = text
		.split(/\r?\n/)
		.map((entry) => entry.trim())
		.find((entry) => entry !== "");
	return (line ?? "container runtime error").slice(0, 300);
}
