import { spawnSync } from "node:child_process";
import { existsSync, statSync } from "node:fs";
import { createServer, type Server } from "node:http";
import { afterEach, describe, expect, it } from "vitest";
import {
	buildSandboxArgs,
	engagementPaths,
	HienaError,
	HienaService,
	type SandboxRunOptions,
	type SandboxRunResult,
	type ToolResult,
} from "../src/index.ts";
import { createTestEngagement, type TestEngagement } from "./support.ts";

function dockerCanaryAvailability(): { ok: boolean; reason: string } {
	const runtime = process.env.HIENA_CONTAINER_RUNTIME?.trim() || "docker";
	const image = process.env.HIENA_SANDBOX_IMAGE?.trim() || "alpine:3.20";
	const info = spawnSync(runtime, ["info"], { encoding: "utf8", timeout: 5000 });
	if (info.error !== undefined || info.status !== 0) {
		return { ok: false, reason: "container runtime daemon is not running" };
	}
	const inspect = spawnSync(runtime, ["image", "inspect", image], { encoding: "utf8", timeout: 5000 });
	if (inspect.error !== undefined || inspect.status !== 0) {
		return { ok: false, reason: `sandbox image ${image} is not available locally` };
	}
	return { ok: true, reason: "available" };
}

const dockerCanary = dockerCanaryAvailability();

let cleanupFns: Array<() => Promise<void> | void> = [];
afterEach(async () => {
	for (const fn of cleanupFns.reverse()) await fn();
	cleanupFns = [];
});

function details<T>(result: ToolResult): T {
	return result.details as unknown as T;
}

function fakeResult(overrides: Partial<SandboxRunResult> = {}): SandboxRunResult {
	return {
		exitCode: 0,
		timedOut: false,
		cancelled: false,
		stdout: "hello\n",
		stderr: "",
		stdoutTruncated: false,
		stderrTruncated: false,
		durationMs: 12,
		image: "alpine:3.20",
		network: "none",
		...overrides,
	};
}

async function setup(
	sandboxRunner?: (options: SandboxRunOptions) => Promise<SandboxRunResult>,
): Promise<{ test: TestEngagement; service: HienaService }> {
	const test = createTestEngagement({ name: "sandbox-test" });
	const service = new HienaService({
		paths: test.paths,
		...(sandboxRunner === undefined ? {} : { sandboxRunner }),
	});
	cleanupFns.push(async () => {
		await service.close();
		test.cleanup();
	});
	return { test, service };
}

describe("sandbox container runner", () => {
	it("builds a network-none, read-only, capability-dropped container command with only the workspace mount", () => {
		const args = buildSandboxArgs({
			image: "alpine:3.20",
			workspaceDir: "/tmp/hiena-workspace",
			command: "curl http://127.0.0.1:1/canary",
			containerName: "hiena-sbx-test",
			uid: 501,
			gid: 20,
		});
		expect(args[0]).toBe("run");
		expect(args).toContain("--rm");
		expect(args).toContain("--pull=never");
		expect(args).toContain("--read-only");
		expect(args).toContain("--cap-drop");
		expect(args).toContain("no-new-privileges");
		expect(args).toContain("--pids-limit");
		expect(args).toContain("--memory");
		expect(args).toContain("--cpus");
		expect(args).toContain("--user");
		expect(args).toContain("501:20");
		expect(args).toContain("--tmpfs");
		expect(args).toContain("/tmp:rw,noexec,nosuid,size=64m");
		expect(args).toContain("--env");
		expect(args).toContain("HOME=/tmp");
		const networkIndex = args.indexOf("--network");
		expect(args[networkIndex + 1]).toBe("none");
		const mountIndex = args.indexOf("--mount");
		expect(args[mountIndex + 1]).toBe("type=bind,source=/tmp/hiena-workspace,target=/work");
		expect(args.filter((entry) => entry === "--mount")).toHaveLength(1);
		expect(args.join(" ")).not.toContain("docker.sock");
		expect(args.join(" ")).not.toContain("-v");
		expect(args.slice(-4)).toEqual(["alpine:3.20", "sh", "-lc", "curl http://127.0.0.1:1/canary"]);
	});

	it("runs through the injectable runner, creates the 0700 workspace, audits, and never falls back to a host shell", async () => {
		const calls: SandboxRunOptions[] = [];
		const { test, service } = await setup(async (options) => {
			calls.push(options);
			return fakeResult({ exitCode: 7, stderr: "boom", stderrTruncated: true });
		});
		const result = details<SandboxRunResult>(
			await service.dispatchTool("sandbox_exec", { command: "echo hi", timeoutMs: 500 }, { toolCallId: "sbx-1" }),
		);
		expect(result).toMatchObject({
			exitCode: 7,
			timedOut: false,
			cancelled: false,
			stdout: "hello\n",
			stderr: "boom",
			stderrTruncated: true,
			network: "none",
		});
		expect(calls).toHaveLength(1);
		const call = calls[0] as SandboxRunOptions;
		expect(call.command).toBe("echo hi");
		expect(call.timeoutMs).toBe(500);
		const workspaceDir = engagementPaths(test.paths, test.engagement.id).sandboxDir;
		expect(call.workspaceDir).toBe(workspaceDir);
		expect(existsSync(workspaceDir)).toBe(true);
		expect(statSync(workspaceDir).mode & 0o777).toBe(0o700);
		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.action === "sandbox_exec" && event.detail?.exitCode === 7 && event.detail?.image === "alpine:3.20",
			),
		).toBe(true);
		expect(audit.some((event) => event.action === "tool_call" && event.toolCallId === "sbx-1")).toBe(true);

		await service.dispatchTool("sandbox_exec", { command: "true" });
		expect(calls.at(-1)?.timeoutMs).toBe(30_000);

		const cancelledController = new AbortController();
		await service.dispatchTool("sandbox_exec", { command: "sleep 1" }, { signal: cancelledController.signal });
		expect(calls.at(-1)?.signal).toBe(cancelledController.signal);
		cancelledController.abort();
		expect(calls.at(-1)?.signal?.aborted).toBe(true);

		await expect(service.dispatchTool("sandbox_exec", { command: "  " })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(service.dispatchTool("sandbox_exec", { command: "x".repeat(9000) })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(service.dispatchTool("sandbox_exec", { command: "true", bogus: 1 })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
	});

	it("reports sandbox_unavailable without running a host shell when the runner is missing", async () => {
		const { service } = await setup(async () => {
			throw new HienaError("sandbox_unavailable", "Sandbox runtime not found: docker");
		});
		await expect(service.dispatchTool("sandbox_exec", { command: "echo hi" })).rejects.toMatchObject({
			code: "sandbox_unavailable",
		});
	});

	it("toggles the strict profile through control actions with audit", async () => {
		const { test, service } = await setup(async () => fakeResult());
		expect(await service.handleControl("strict_get")).toEqual({ enabled: false });
		expect(await service.handleControl("strict_set", { enabled: true })).toEqual({ enabled: true });
		expect(await service.handleControl("strict_get")).toEqual({ enabled: true });
		expect(test.engagement.store.getStrictMode()).toBe(true);
		const audit = test.engagement.store.listAudit();
		expect(
			audit.some(
				(event) =>
					event.action === "strict_mode_changed" && event.actor === "user" && event.detail?.enabled === true,
			),
		).toBe(true);
		expect(await service.handleControl("strict_set", { enabled: false })).toEqual({ enabled: false });
		await expect(service.handleControl("strict_set", { enabled: "yes" })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
		await expect(service.handleControl("strict_set", { enabled: true, bogus: 1 })).rejects.toMatchObject({
			code: "invalid_arguments",
		});
	});
});

describe.skipIf(!dockerCanary.ok)("sandbox_exec Docker canary (requires docker daemon + image)", () => {
	it("cannot reach a host canary listener from a strict engagement through the sandbox shell", async () => {
		const canaryRequests: string[] = [];
		const canary: Server = createServer((req, res) => {
			canaryRequests.push(req.url ?? "/");
			res.writeHead(200, { "content-type": "text/plain" });
			res.end("canary-reached");
		});
		await new Promise<void>((resolve) => canary.listen(0, "127.0.0.1", resolve));
		cleanupFns.push(async () => {
			canary.closeAllConnections();
			await new Promise<void>((resolve) => canary.close(() => resolve()));
		});
		const address = canary.address();
		if (address === null || typeof address === "string") throw new Error("canary server has no port");
		const port = address.port;
		const test = createTestEngagement({
			name: "sandbox-canary",
			rules: [{ effect: "allow", hosts: ["app.example.test"], paths: ["/"], methods: ["GET"] }],
		});
		const service = new HienaService({ paths: test.paths });
		cleanupFns.push(async () => {
			await service.close();
			test.cleanup();
		});
		await service.handleControl("strict_set", { enabled: true });
		const result = details<SandboxRunResult>(
			await service.dispatchTool("sandbox_exec", {
				command: `wget -T 2 -qO- http://127.0.0.1:${port}/canary; echo exit:$?`,
			}),
		);
		expect(result.network).toBe("none");
		expect(result.stdout).not.toContain("canary-reached");
		expect(canaryRequests).toEqual([]);
	});
});
