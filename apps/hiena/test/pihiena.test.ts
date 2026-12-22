import { existsSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
	clonePolicy,
	createEngagement,
	engagementPaths,
	getActiveEngagementId,
	openActiveEngagement,
	parseScopeSpecs,
	resolveHienaPaths,
} from "@pi-hiena/core";
import { afterEach, describe, expect, it } from "vitest";
import { runPihiena } from "../src/pihiena.ts";

const cleanup: Array<() => void> = [];
afterEach(() => {
	for (const fn of cleanup.splice(0).reverse()) fn();
});

function capture(): { out: string[]; err: string[]; stdout: (text: string) => void; stderr: (text: string) => void } {
	const out: string[] = [];
	const err: string[] = [];
	return {
		out,
		err,
		stdout: (text) => out.push(text),
		stderr: (text) => err.push(text),
	};
}

function tempHome(): { dir: string; paths: ReturnType<typeof resolveHienaPaths> } {
	const dir = mkdtempSync(join(tmpdir(), "pihiena-test-"));
	cleanup.push(() => rmSync(dir, { recursive: true, force: true }));
	return { dir, paths: resolveHienaPaths(dir) };
}

function fakeSpawn(): {
	calls: Array<{ command: string; args: string[]; env: NodeJS.ProcessEnv }>;
	spawnPi: (command: string, args: string[], env: NodeJS.ProcessEnv) => Promise<number>;
} {
	const calls: Array<{ command: string; args: string[]; env: NodeJS.ProcessEnv }> = [];
	return {
		calls,
		spawnPi: async (command, args, env) => {
			calls.push({ command, args, env });
			return 0;
		},
	};
}

describe("pihiena launcher", () => {
	it("prints help without launching Pi", async () => {
		const captured = capture();
		const spawn = fakeSpawn();
		const { paths } = tempHome();
		const code = await runPihiena(["--help"], { ...captured, paths, spawnPi: spawn.spawnPi });
		expect(code).toBe(0);
		expect(captured.out.join("")).toContain("Usage: pihiena");
		expect(captured.out.join("")).toContain("--scope");
		expect(spawn.calls).toHaveLength(0);
	});

	it("parses host, wildcard, and URL scope specs into allow rules", () => {
		const parsed = parseScopeSpecs([
			"example.com",
			"*.example.com",
			"https://app.example.com/api",
			"http://127.0.0.1:8080/check",
		]);
		expect(parsed.hasPrivateHost).toBe(true);
		expect(parsed.rules).toEqual([
			{ effect: "allow", hosts: ["example.com"] },
			{ effect: "allow", hosts: ["*.example.com"] },
			{
				effect: "allow",
				hosts: ["app.example.com"],
				schemes: ["https"],
				paths: ["/api"],
			},
			{
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [8080],
				paths: ["/check"],
			},
		]);
		expect(() => parseScopeSpecs(["not a host"])).toThrow();
		expect(() => parseScopeSpecs(["example.com..bad"])).toThrow();
	});

	it("creates an engagement from --scope, persists rules, and launches Pi with strict Hiena-only args", async () => {
		const captured = capture();
		const spawn = fakeSpawn();
		const { paths } = tempHome();
		const code = await runPihiena(
			[
				"--scope",
				"example.com",
				"--scope=*.example.com",
				"--scope",
				"https://app.example.com/api",
				"--scope",
				"http://127.0.0.1:8080/check",
				"--allow-private",
				"--model",
				"openai/test-model",
				"hello world",
			],
			{ ...captured, paths, spawnPi: spawn.spawnPi },
		);
		expect(code).toBe(0);
		expect(captured.err).toEqual([]);
		const activeId = getActiveEngagementId(paths);
		expect(activeId).toMatch(/^eng_/);
		const engagement = openActiveEngagement(paths);
		try {
			expect(engagement.name).toBe("pihiena");
			const scope = engagement.currentScope();
			expect(scope.policy.rules).toHaveLength(4);
			expect(scope.policy.network.allowPrivateAddresses).toBe(true);
			expect(scope.policy.rules.every((rule) => rule.effect === "allow")).toBe(true);
			expect(scope.policy.rules[3]).toEqual({
				effect: "allow",
				hosts: ["127.0.0.1"],
				schemes: ["http"],
				ports: [8080],
				paths: ["/check"],
			});
			const audit = engagement.store.listAudit();
			expect(audit.some((event) => event.action === "scope_revision_created" && event.actor === "user")).toBe(true);
			expect(
				audit.some((event) => event.action === "scope_revision_created" && event.detail?.note === "pihiena: scope"),
			).toBe(true);
		} finally {
			engagement.close();
		}
		expect(spawn.calls).toHaveLength(1);
		const call = spawn.calls[0] as { command: string; args: string[]; env: NodeJS.ProcessEnv };
		expect(call.command).toMatch(/cli\.js$/);
		expect(call.env.HIENA_HOME).toBe(paths.home);
		expect(call.env.PI_SKIP_VERSION_CHECK).toBe("1");
		expect(call.env.PI_APP_TITLE).toBe("Hiena");
		const agentDir = join(paths.home, "agent");
		expect(call.args.slice(0, 6)).toEqual([
			"--no-extensions",
			"-e",
			expect.stringMatching(/packages\/hiena-pi\/dist\/index\.js$/),
			"--no-builtin-tools",
			"--no-mcp",
			"--no-skills",
		]);
		expect(call.args.slice(6, 8)).toEqual(["--agent-dir", agentDir]);
		expect(call.args.slice(8)).toEqual(["--model", "openai/test-model", "hello world"]);
		expect(existsSync(call.args[2] as string)).toBe(true);
		expect(existsSync(agentDir)).toBe(true);
		expect(existsSync(join(agentDir, "settings.json"))).toBe(true);
		expect(existsSync(join(agentDir, "themes", "hiena-dark.json"))).toBe(true);
		expect(existsSync(join(agentDir, "themes", "hiena-light.json"))).toBe(true);
		expect(captured.out.join("")).toContain("Engagement: pihiena");
		expect(captured.out.join("")).toContain("4 allow, 0 deny");
	});

	it("launches directly without prompts when scope is empty and creates the pihiena engagement", async () => {
		const captured = capture();
		const spawn = fakeSpawn();
		const { paths } = tempHome();
		const code = await runPihiena([], { ...captured, paths, spawnPi: spawn.spawnPi });
		expect(code).toBe(0);
		expect(captured.err).toEqual([]);
		const engagement = openActiveEngagement(paths);
		try {
			expect(engagement.name).toBe("pihiena");
			expect(engagement.currentScope().policy.rules).toEqual([]);
		} finally {
			engagement.close();
		}
		expect(captured.out.join("")).toContain("Scope kosong");
		expect(captured.out.join("")).toContain("prompt pertama");
		const call = spawn.calls[0] as { args: string[]; env: NodeJS.ProcessEnv };
		expect(call.args).toContain("--no-extensions");
		expect(call.args).toContain("--no-builtin-tools");
		expect(call.args).toContain("--no-skills");
		expect(call.args).toContain("--agent-dir");
		expect(call.env.PI_SKIP_VERSION_CHECK).toBe("1");
		void paths;
	});

	it("uses an existing engagement and scope without scope/name prompts, supports --engagement, and built-in tools opt-in", async () => {
		const captured = capture();
		const spawn = fakeSpawn();
		const { paths } = tempHome();
		const created = createEngagement(paths, "existing");
		const engagement = openActiveEngagement(paths);
		const policy = clonePolicy(engagement.currentScope().policy);
		policy.rules.push({ effect: "allow", hosts: ["existing.example.test"], methods: ["GET"] });
		engagement.commitScope(policy, "seed");
		engagement.close();
		expect(engagementPaths(paths, created.id).sandboxDir).toBeTruthy();
		const code = await runPihiena(["--with-builtin-tools", "--print", "hi"], {
			...captured,
			paths,
			spawnPi: spawn.spawnPi,
		});
		expect(code).toBe(0);
		expect(spawn.calls[0]?.args.slice(0, 4)).toEqual([
			"--agent-dir",
			join(paths.home, "agent"),
			"-e",
			expect.stringMatching(/packages\/hiena-pi\/dist\/index\.js$/),
		]);
		expect(spawn.calls[0]?.args).not.toContain("--no-builtin-tools");
		expect(spawn.calls[0]?.args).not.toContain("--no-extensions");
		expect(spawn.calls[0]?.args.slice(4)).toEqual(["--print", "hi"]);

		// --engagement name creates a new engagement and selects it.
		const code2 = await runPihiena(["--engagement", "second", "--scope", "second.example.test"], {
			...captured,
			paths,
			spawnPi: spawn.spawnPi,
		});
		expect(code2).toBe(0);
		expect(getActiveEngagementId(paths)).not.toBe(created.id);
		const second = openActiveEngagement(paths);
		try {
			expect(second.name).toBe("second");
			expect(second.currentScope().policy.rules).toEqual([{ effect: "allow", hosts: ["second.example.test"] }]);
		} finally {
			second.close();
		}
	});

	it("warns without prompting when non-interactive and scope is empty, and returns errors from bad flags", async () => {
		const captured = capture();
		const spawn = fakeSpawn();
		const { paths } = tempHome();
		const code = await runPihiena(["--print", "hello"], {
			...captured,
			paths,
			spawnPi: spawn.spawnPi,
		});
		expect(code).toBe(0);
		expect(captured.out.join("")).toContain("Scope kosong");
		expect(captured.err.join("")).toEqual("");
		expect(spawn.calls).toHaveLength(1);

		const bad = capture();
		expect(await runPihiena(["--scope"], { ...bad, paths, spawnPi: spawn.spawnPi })).toBe(1);
		expect(bad.err.join("")).toContain("Missing value for --scope");
		const badScope = capture();
		expect(await runPihiena(["--scope", "not a host"], { ...badScope, paths, spawnPi: spawn.spawnPi })).toBe(1);
		expect(badScope.err.join("")).toContain("Error [invalid_arguments]");
	});
});
